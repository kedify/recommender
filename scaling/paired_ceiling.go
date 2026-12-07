package scaling

import (
	"fmt"
	"math"
	"strconv"
)

// Pair samples reuse the driver readings. The two continuity fields attest
// that both inputs passed the ceiling-specific checks in this collection pass.
func pairProof(so object, h controller, snap Snapshot) bool {
	c, s := snap.Config, snap.Sample
	if s.Current == nil || *s.Current != c.Max || driverIndex(c.Driver, s) == 0 {
		return false
	}
	selected := s.DriverSelection - 1
	if !pairDemandKnown(c, s) || !independentLeader(c, s) {
		return false
	}
	for i, signal := range c.Driver.Signals {
		t := so.Spec.Triggers[i]
		switch signal.Kind {
		case externalAverage:
			if !knownExternalScaler(t.Type) {
				return false
			}
			// A substitute or unbounded lag cannot justify a higher ceiling.
			// A valid lower-ranked reading cannot change a measured HPA winner.
			if i == selected || needsMeasuredPeer(c.Driver.Signals[selected].Type) {
				if !partitionCapacityKnown(t) || !measuredForecast(t, *s.DriverReadings[i], c.Max) {
					return false
				}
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

// Do not attest a sample to older consumers if an undeclared source
// supplies the winning count, corroborates it or resolves its rounding.
func pairDemandKnown(c Config, s Sample) bool {
	selected := s.DriverSelection - 1
	leader, other := c.Driver.Signals[selected], c.Driver.Signals[1-selected]
	if !pairSourceKnown(c, leader) {
		return false
	}
	if pairSourceKnown(c, other) {
		return true
	}
	if needsMeasuredPeer(leader.Type) {
		return false
	}
	if leader.Kind != externalAverage {
		return true
	}
	low, high, ok := externalBand(c.Max, *s.DriverReadings[selected], leader.Target)
	return ok && low == high
}

func pairSourceKnown(c Config, signal DriverSignal) bool {
	if signal.Type == "redis" {
		return c.Exclusive || signal.Demand == "ready-items"
	}
	return !queryMetric(signal.Type) || validDeclaredDemand(signal.Demand)
}

// A forecast or a potentially mixed HTTP competitor cannot narrow a measured
// external winner's rounding interval, even when the HPA names the winner.
func independentLeader(c Config, s Sample) bool {
	selected := s.DriverSelection - 1
	leader, other := c.Driver.Signals[selected], c.Driver.Signals[1-selected]
	uncertainPeer := needsMeasuredPeer(other.Type) || isKafkaScaler(other.Type) && !other.PartitionBounded
	if leader.Kind != externalAverage || needsMeasuredPeer(leader.Type) || !uncertainPeer {
		return true
	}
	low, high, ok := externalBand(c.Max, *s.DriverReadings[selected], leader.Target)
	return ok && low == high
}

// A high-error forecast can return a fixed substitute. Only accept a forecast
// when that substitute could not have produced the HPA's rounded average.
func measuredForecast(t trigger, reading int64, replicas int) bool {
	if t.Type != "kedify-predictive" {
		return true
	}
	raw := t.Metadata["highMapeDefaultReturnValue"]
	fallback, err := strconv.ParseFloat(raw, 64)
	if raw == "" || (err == nil && fallback == 0) {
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
		if lower[ext] != upper[ext] {
			return 0, false
		}
		return int(lower[ext]), true
	}
	lo, hi := max(lower[0], lower[1]), max(upper[0], upper[1])
	return int(hi), lo == hi && hi > int64(c.Max) && upper[selected] >= hi
}

// A forecast or a potentially mixed HTTP reading cannot establish the count alone.
func measuredExternalSupports(c Config, s Sample, index, candidate int) bool {
	signal := c.Driver.Signals[index]
	if signal.Kind != externalAverage || needsMeasuredPeer(signal.Type) {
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
	leastSelectedPressure := math.Inf(1)
	var greatestMeasured float64
	for i, s := range window {
		if driverIndex(c.Driver, s) != 0 && !pairDemandKnown(c, s) {
			r.Next = queryHold
			return
		}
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
		leader := c.Driver.Signals[selected].Type
		other := c.Driver.Signals[1-selected]
		needsPeer := needsMeasuredPeer(leader)
		if isHTTPScaler(leader) && isKafkaScaler(other.Type) && !other.PartitionBounded {
			r.Next = "Verify Kafka partition capacity before using lag to corroborate the HTTP reading."
			return
		}
		if needsPeer && !measuredExternalSupports(c, s, 1-selected, candidate) {
			if isHTTPScaler(leader) {
				r.Next = "The HTTP HPA reading can combine request rate and concurrency. A separately measured external trigger must support the same ceiling."
				return
			}
			r.Next = "The forecast reached the cap. Wait for a measured external trigger to support the same increase."
			return
		}
		if !independentLeader(c, s) {
			r.Next = "The measured trigger's rounded reading does not independently establish a higher ceiling."
			return
		}
		if needsPeer {
			selectedSignal := c.Driver.Signals[selected]
			upper := int64(c.Max) * *s.DriverReadings[selected]
			leastSelectedPressure = min(leastSelectedPressure, float64(upper)/float64(selectedSignal.Target))
			lower := int64(c.Max)*(*s.DriverReadings[1-selected]-1) + 1
			greatestMeasured = max(greatestMeasured, float64(lower)/float64(other.Target))
		} else {
			measuredSelected = true
		}
		for j, reading := range s.DriverReadings {
			required := j == selected || needsPeer
			if required && i > 0 && (changes[j].used || changes[j].previous == *reading) && s.At-changes[j].last > MaxGap.Milliseconds() {
				r.Next = "Wait for fresh updates from the triggers supporting the higher ceiling."
				return
			}
			changes[j].observe(s.At, *reading)
			changes[j].used = changes[j].used || required
		}
	}
	if !measuredSelected && greatestMeasured <= leastSelectedPressure {
		r.Next = "Wait for the measured trigger to drive scaling or exceed pressure the HPA acted on."
		return
	}
	for _, v := range changes {
		if v.used && (!v.rose || !v.fell) {
			r.Next = "Wait for fresh rises and falls in each leading signal while the higher replica count stays consistent."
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
	for i, signal := range c.Driver.Signals {
		if isHTTPScaler(signal.Type) {
			r.Reason = fmt.Sprintf("The HPA was capped at %d ready replicas for five minutes. The separate %s trigger supports %d replicas.", c.Max, c.Driver.Signals[1-i].Type, candidate)
			break
		}
	}
	r.Next = fmt.Sprintf("Review spec.maxReplicaCount within the approved ceiling of %d. Recheck demand after the change.", c.MaxSafeReplicas)
}

func stableCeilingSample(c Config, s, first Sample) bool {
	return s.CeilingTargetVersion > 0 && s.CeilingTargetVersion == first.CeilingTargetVersion && s.CeilingLimitedSince > 0 && s.CeilingLimitedSince <= first.At && s.CeilingLimitedSince == first.CeilingLimitedSince &&
		s.ReadStart > 0 && s.ReadStart <= s.At && s.At-s.ReadStart <= MaxGap.Milliseconds() && s.Current != nil && *s.Current == c.Max && s.Active != nil && *s.Active
}
