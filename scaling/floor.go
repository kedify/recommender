package scaling

import (
	"fmt"
	"math"
	"slices"
	"time"
)

// Estimate how much sampled time at zero a longer cooldown would cover.
// Compare the shortest extension covering a majority of completed returns to
// continuous warm capacity, including the unfinished idle period in the cost.
func warmIdleCoverage(completed []int64, ongoing int64) bool {
	if len(completed) < 3 {
		return false
	}
	ordered := slices.Clone(completed)
	slices.Sort(ordered)
	if ordered[0] <= 0 {
		return false
	}
	extension := ordered[len(ordered)/2]
	covered, total := min(extension, ongoing), ongoing
	for _, zero := range ordered {
		covered += min(extension, zero)
		total += zero
	}
	return covered*3 >= total*2
}

// An observed zero-to-active transition can be a schedule or a forecast. Only
// use it as evidence of incoming work when the generated metric matches a
// reactive source. This uses the controller snapshot already in memory.
func reactiveActivation(so object, h controller, c Config) bool {
	if c.Min != 0 || len(so.Spec.Triggers) != 1 || len(h.Spec.Metrics) != 1 || len(so.Spec.Advanced.ScalingModifiers) != 0 || len(so.Spec.Fallback) != 0 && string(so.Spec.Fallback) != "null" {
		return false
	}
	t := so.Spec.Triggers[0]
	if t.UseCachedMetrics {
		return false
	}
	if m := c.CeilingMetric; m != nil && (m.RabbitReady || m.PartitionBounded) {
		return true
	}
	if t.Type != "redis" || (t.MetricType != "" && t.MetricType != "AverageValue") || len(so.Status.ExternalMetricNames) != 1 {
		return false
	}
	m := h.Spec.Metrics[0]
	return m.Type == "External" && m.External != nil && m.External.Target.Type == "AverageValue" && m.External.Metric.matchesOwner(c.Owner) &&
		m.External.Metric.Name == so.Status.ExternalMetricNames[0] && matchesExternalSettings(so, 0, t, m.External.Metric.Name, metricMilli(m.External.Target.AverageValue))
}

func cpuFloorEligible(c Config) bool {
	m := c.CeilingMetric
	return c.Min >= 2 && c.Min <= math.MaxInt32 && c.Min < c.Max && c.TriggerCount == 1 && c.IdleReplicas == nil &&
		m != nil && m.Kind == cpuUtilization && m.Name == "cpu" && m.Container == "" && m.RequestMilliCPU > 0 && m.RequestMilliCPU <= math.MaxInt32 && m.Target > 0 && m.Target <= math.MaxInt32
}

// The caller has already verified the floor, target readiness and the HPA's
// explicit, unstabilized TooFewReplicas condition across this suffix.
func applyFloorReduction(r *Result, limited []Sample) {
	c := r.Config
	if !cpuFloorEligible(c) || c.CeilingIssue != "" || c.MaxSafeReplicas > 0 && c.Min-1 > c.MaxSafeReplicas {
		return
	}
	block := 5 * time.Minute
	if c.ScaleDownSeconds != nil && *c.ScaleDownSeconds > 300 {
		if *c.ScaleDownSeconds > 3600 {
			return
		}
		block = time.Duration(*c.ScaleDownSeconds) * time.Second
	}
	last := limited[len(limited)-1]
	r.Next = "Observe three sustained periods of changing whole-workload CPU at the minimum with enough capacity on one fewer worker."
	first := len(limited)
	for first > 0 {
		s := limited[first-1]
		if s.Active == nil || !*s.Active || s.Current == nil || *s.Current != c.Min || s.ReadStart <= 0 || s.ReadStart > s.At || s.At-s.ReadStart > MaxGap.Milliseconds() || s.CeilingTargetVersion <= 0 || s.CeilingTargetVersion != last.CeilingTargetVersion || s.CeilingLimitedSince <= 0 || s.CeilingLimitedSince != last.CeilingLimitedSince || s.CeilingReading == nil {
			break
		}
		first--
	}
	limited = limited[first:]
	if len(limited) == 0 || last.At-limited[0].At < (3*block).Milliseconds() {
		return
	}
	var peak int64
	for _, s := range limited {
		reading := *s.CeilingReading
		// HPA utilization is truncated. Check the upper end of that interval
		// against the remaining capacity, including earlier peaks in this run.
		if reading <= 0 || reading > math.MaxInt32 || int64(c.Min)*(reading+1) > int64(c.Min-1)*c.CeilingMetric.Target {
			r.Next = "The observed CPU peak leaves insufficient measured headroom on one fewer worker."
			return
		}
		peak = max(peak, reading)
	}
	first = len(limited) - 1
	for first > 0 && last.At-limited[first].At < (3*block).Milliseconds() {
		first--
	}
	window := limited[first:]
	var changes [3]ceilingChanges
	var lows, highs [3]int64
	var latestChange ceilingChanges
	for _, s := range window {
		reading := *s.CeilingReading
		if latestChange.last > 0 && s.At-latestChange.last > MaxGap.Milliseconds() {
			r.Next = "Confirm fresh, changing HPA CPU readings throughout the three observation periods."
			return
		}
		latestChange.observe(s.At, reading)
		part := 2 - min(2, int((last.At-s.At)/block.Milliseconds()))
		if lows[part] == 0 || reading < lows[part] {
			lows[part] = reading
		}
		highs[part] = max(highs[part], reading)
		changes[part].observe(s.At, reading)
	}
	// Require a real demand cycle per interval, beyond whole-percent noise.
	for i, v := range changes {
		if !v.rose || !v.fell || highs[i]-lows[i] < 2 || (highs[i]-lows[i])*5 < highs[i] {
			return
		}
	}
	r.From, r.Points = limited[0].At, controllerPoints(limited)
	r.Proposed = pointer(c.Min - 1)
	projected := (int64(c.Min)*(peak+1) + int64(c.Min-2)) / int64(c.Min-1)
	r.Reason = fmt.Sprintf("Average CPU peaked at %d%% of requests over %s with %d workers ready. Demand rose and fell in each of the last three %s periods. At a minimum of %d and the same total demand, average CPU would be at most %d%% against a %d%% target.", peak, (time.Duration(last.At-r.From) * time.Millisecond).Round(time.Second), c.Min, block, c.Min-1, projected, c.CeilingMetric.Target)
	r.Next = "If you want to reduce baseline capacity, trial one fewer worker and check load distribution, latency and throughput under similar demand."
	r.Warning = "This reduces spare capacity. Check availability requirements, failure recovery and demand outside this window."
	if c.Min == 2 {
		r.Warning = "A single ready worker leaves no spare during a disruption. Check PodDisruptionBudgets, availability requirements and demand outside this window."
	}
	r.scoreReplicaWindow(window)
}
