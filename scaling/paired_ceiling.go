package scaling

import (
	"fmt"
	"math"
)

// Pair samples reuse the driver readings. The two continuity fields attest
// that both inputs passed the ceiling-specific checks in this collection pass.
func pairProof(so object, h controller, snap Snapshot) bool {
	c, s := snap.Config, snap.Sample
	if s.Current == nil || *s.Current != c.Max || driverIndex(c.Driver, s) == 0 {
		return false
	}
	for i, signal := range c.Driver.Signals {
		t := so.Spec.Triggers[i]
		switch signal.Kind {
		case externalAverage:
			if !knownExternalScaler(t.Type) {
				return false
			}
			// When idle consumers are allowed the effective lag no longer
			// establishes partition parallelism for the proposed workers.
			if (t.Type == "kafka" || t.Type == "kedify-kafka") && t.Metadata["allowIdleConsumers"] != "" && t.Metadata["allowIdleConsumers"] != "false" {
				return false
			}
			if !measuredForecast(t, *s.DriverReadings[i], c.Max) {
				return false
			}
		case "Utilization":
			if signal.Type != "cpu" || !pairCPUReading(h, t, signal, *s.DriverReadings[i]) {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// A high-error forecast can return a fixed substitute. Only accept a forecast
// when that substitute could not have produced the HPA's rounded average.
func measuredForecast(t trigger, reading int64, replicas int) bool {
	if t.Type != "kedify-predictive" {
		return true
	}
	raw := t.Metadata["highMapeDefaultReturnValue"]
	if raw == "" || raw == "0" {
		return reading > 0
	}
	value := metricMilli(raw)
	if value <= 0 || replicas < 1 {
		return false
	}
	return reading != 1+(value-1)/int64(replicas)
}

func pairCPUReading(h controller, t trigger, signal DriverSignal, pct int64) bool {
	request := signal.RequestMilliCPU
	if request <= 0 || request > math.MaxInt32 || pct < 0 || pct > math.MaxInt32 {
		return false
	}
	for _, row := range h.Status.CurrentMetrics {
		x := cpuSource(row, t.Metadata["containerName"])
		if x == nil || x.Name != "cpu" || x.Current.AverageUtilization == nil || int64(*x.Current.AverageUtilization) != pct {
			continue
		}
		milli := metricMilli(x.Current.AverageValue)
		return (milli > 0 || x.Current.AverageValue == "0") && milli <= math.MaxInt32 && milli*100 < (pct+1)*request && (milli+1)*100 > pct*request
	}
	return false
}

// Both ends of the interval are possible uncapped replica proposals. HPA
// rounds its published external average up to the nearest milli-unit.
func externalBand(n int, reading, target int64) (int64, int64, bool) {
	if n < 1 || int64(n) > math.MaxInt32 || reading < 0 || reading > maxExactMetric/int64(n) || target <= 0 || target > maxExactMetric {
		return 0, 0, false
	}
	if reading == 0 {
		return 0, 0, true
	}
	total := int64(n) * reading
	low := 1 + (total-int64(n))/target
	high := 1 + (total-1)/target
	return low, high, high <= math.MaxInt32
}

// A named CPU selection can establish at most one extra worker. The HPA
// reports utilization before its internal adjustment for missing Pod samples.
func pairReplicas(c Config, s Sample) (int, bool) {
	selected := driverIndex(c.Driver, s) - 1
	if selected < 0 || len(c.Driver.Signals) != 2 {
		return 0, false
	}
	var lower, upper [2]int64
	cpu := -1
	for i, signal := range c.Driver.Signals {
		v := *s.DriverReadings[i]
		if signal.Kind == externalAverage && knownExternalScaler(signal.Type) {
			var ok bool
			lower[i], upper[i], ok = externalBand(c.Max, v, signal.Target)
			if !ok {
				return 0, false
			}
		} else if signal.Type == "cpu" && signal.Kind == "Utilization" && cpu == -1 && signal.RequestMilliCPU > 0 && signal.RequestMilliCPU <= math.MaxInt32 && signal.Target > 0 && signal.Target <= math.MaxInt32 && v >= 0 && v <= math.MaxInt32 {
			cpu = i
		} else {
			return 0, false
		}
	}
	if cpu >= 0 {
		ext := 1 - cpu
		signal := c.Driver.Signals[cpu]
		pct := *s.DriverReadings[cpu]
		if selected == cpu {
			// Require all compatible external counts to fit the supported CPU step.
			m := CeilingMetric{Kind: cpuUtilization, Target: signal.Target, RequestMilliCPU: signal.RequestMilliCPU}
			n, ok := m.replicas(c.Max, pct)
			return n, ok && upper[ext] <= int64(n)
		}
		if lower[ext] <= int64(c.Max) {
			return 0, false
		}
		if pct > signal.Target {
			return c.Max + 1, true
		}
		if lower[ext] != upper[ext] {
			return 0, false
		}
		return int(lower[ext]), true
	}
	lo, hi := max(lower[0], lower[1]), max(upper[0], upper[1])
	return int(hi), lo == hi && hi > int64(c.Max) && upper[selected] >= hi
}

// A forecast can explain a cap. A measured sibling must independently justify
// the proposed ceiling on any pass where the HPA names a forecast as its winner.
func corroboratesForecast(c Config, s Sample, index, candidate int) bool {
	signal := c.Driver.Signals[index]
	if signal.Type == "cpu" {
		m := CeilingMetric{Kind: cpuUtilization, Target: signal.Target, RequestMilliCPU: signal.RequestMilliCPU}
		n, ok := m.replicas(c.Max, *s.DriverReadings[index])
		return ok && n == candidate
	}
	if signal.Kind != externalAverage || signal.Type == "kedify-predictive" {
		return false
	}
	low, high, ok := externalBand(c.Max, *s.DriverReadings[index], signal.Target)
	return ok && low == high && low == int64(candidate)
}

type ceilingChanges struct {
	last             int64
	previous         int64
	rose, fell, used bool
}

func (v *ceilingChanges) observe(at, reading int64) {
	if v.last == 0 {
		v.last = at
	} else if reading != v.previous {
		v.rose = v.rose || reading > v.previous
		v.fell = v.fell || reading < v.previous
		v.last = at
	}
	v.previous = reading
}

func applyPairCeiling(r *Result, window []Sample) {
	c := r.Config
	if c.Driver == nil || c.Driver.Issue != "" || len(c.Driver.Signals) != 2 {
		r.Next = "Verify that both triggers map to distinct, supported per-replica HPA metrics."
		return
	}
	var changes [2]ceilingChanges
	var candidate int
	var measuredSelected bool
	// An external metric the HPA selected while capped was outside its
	// scale-up tolerance. Compare rounded bounds across this same HPA epoch
	// without assuming a cluster-wide tolerance value.
	leastSelectedForecast := math.Inf(1)
	var greatestMeasured float64
	for i, s := range window {
		if !stableCeilingSample(c, s, window[0]) || driverIndex(c.Driver, s) == 0 {
			r.Next = "Verify both fresh HPA readings, a stable Deployment and uninterrupted maximum pressure. Check CPU requests, forecast fallback and Kafka idle-consumer settings."
			return
		}
		n, ok := pairReplicas(c, s)
		if !ok || (i > 0 && n != candidate) {
			r.Next = "The two readings do not establish one consistent higher ceiling. Check rounding, CPU coverage and which trigger the HPA selected."
			return
		}
		candidate = n
		selected := s.DriverSelection - 1
		forecastLeads := c.Driver.Signals[selected].Type == "kedify-predictive"
		if forecastLeads && !corroboratesForecast(c, s, 1-selected, candidate) {
			r.Next = "The forecast reached the cap. Wait for measured demand from the other trigger to support the same increase."
			return
		}
		if forecastLeads {
			forecast := c.Driver.Signals[selected]
			other := c.Driver.Signals[1-selected]
			upper := int64(c.Max) * *s.DriverReadings[selected]
			leastSelectedForecast = min(leastSelectedForecast, float64(upper)/float64(forecast.Target))
			if other.Kind == externalAverage {
				lower := int64(c.Max)*(*s.DriverReadings[1-selected]-1) + 1
				greatestMeasured = max(greatestMeasured, float64(lower)/float64(other.Target))
			}
		} else {
			measuredSelected = true
		}
		for j, reading := range s.DriverReadings {
			required := j == selected || forecastLeads
			if required && i > 0 && s.At-changes[j].last > MaxGap.Milliseconds() {
				r.Next = "Wait for fresh updates from the triggers supporting the higher ceiling."
				return
			}
			changes[j].observe(s.At, *reading)
			changes[j].used = changes[j].used || required
		}
	}
	if !measuredSelected && greatestMeasured <= leastSelectedForecast {
		r.Next = "The forecast led throughout. Wait for the measured trigger to drive scaling or exceed pressure the HPA acted on."
		return
	}
	for _, v := range changes {
		if v.used && (!v.rose || !v.fell) {
			r.Next = "Observe demand rising and falling within the same replica band for each trigger that leads."
			return
		}
	}
	if candidate > c.MaxSafeReplicas {
		r.Next = fmt.Sprintf("Demand points to %d replicas, above the workload's approved ceiling of %d.", candidate, c.MaxSafeReplicas)
		return
	}
	r.From = window[0].At
	r.Points = controllerPoints(window)
	r.Proposed = pointer(candidate)
	r.Reason = fmt.Sprintf("At %d ready replicas for five minutes, the HPA was limited and the two trigger readings supported a ceiling of %d.", c.Max, candidate)
	r.Next = fmt.Sprintf("Review spec.maxReplicaCount within the approved ceiling of %d. Recheck demand after the change.", c.MaxSafeReplicas)
}

func stableCeilingSample(c Config, s, first Sample) bool {
	return s.CeilingTargetVersion > 0 && s.CeilingTargetVersion == first.CeilingTargetVersion && s.CeilingLimitedSince > 0 && s.CeilingLimitedSince <= first.At && s.CeilingLimitedSince == first.CeilingLimitedSince &&
		s.ReadStart > 0 && s.ReadStart <= s.At && s.At-s.ReadStart <= MaxGap.Milliseconds() && s.Current != nil && *s.Current == c.Max && s.Active != nil && *s.Active
}
