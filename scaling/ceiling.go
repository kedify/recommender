package scaling

import (
	"fmt"
	"math"
	"strconv"
	"time"

	"k8s.io/apimachinery/pkg/api/resource"
)

const (
	externalAverage = "ExternalAverageValue"
	cpuUtilization  = "CPUUtilization"
	maxExactMetric  = 1 << 52
)

// External target and readings use Kubernetes milli-units per replica.
// CPU target and readings are whole percentages of the effective CPU request.
type CeilingMetric struct {
	Kind            string `json:"kind"`
	Name            string `json:"name"`
	Target          int64  `json:"target"`
	Container       string `json:"container,omitempty"`
	RequestMilliCPU int64  `json:"requestMilliCPU,omitempty"`
}

// The wire gauge must round-trip the opaque resource version exactly. Never
// order or subtract versions. Unsupported representations keep a review.
func targetVersion(version string) int64 {
	n, err := strconv.ParseInt(version, 10, 64)
	if err != nil || n <= 0 || n > maxExactMetric || strconv.FormatInt(n, 10) != version {
		return 0
	}
	return n
}

// A transition after the start of the observed window can reveal an
// interruption between Agent passes.
func limitSince(conditions []condition) int64 {
	var active, limited int64
	for _, c := range conditions {
		if c.Status != "True" || c.LastTransitionTime == nil {
			continue
		}
		switch c.Type {
		case "ScalingActive":
			active = c.LastTransitionTime.UnixMilli()
		case "ScalingLimited":
			limited = c.LastTransitionTime.UnixMilli()
		}
	}
	if active <= 0 || limited <= 0 {
		return 0
	}
	return max(active, limited)
}

func metricMilli(raw string) int64 {
	if raw == "" || len(raw) > 64 {
		return 0
	}
	q, err := resource.ParseQuantity(raw)
	if err != nil || q.Sign() <= 0 || q.Cmp(*resource.NewMilliQuantity(maxExactMetric, resource.DecimalSI)) > 0 {
		return 0
	}
	n := q.MilliValue()
	// Sub-milli precision falls outside this representation.
	if q.Cmp(*resource.NewMilliQuantity(n, resource.DecimalSI)) != 0 {
		return 0
	}
	return n
}

func (id identifier) matchesOwner(owner string) bool {
	return dnsName.MatchString(id.Name) && len(id.Name) <= 253 && len(id.Selector.MatchLabels) == 1 && id.Selector.MatchLabels["scaledobject.keda.sh/name"] == owner && len(id.Selector.MatchExpressions) == 0
}

func cpuSource(m metric, container string) *resourceMetric {
	if container == "" && m.Type == "Resource" {
		return m.Resource
	}
	if container != "" && m.Type == "ContainerResource" && m.ContainerResource != nil && m.ContainerResource.Container == container {
		return m.ContainerResource
	}
	return nil
}

func ceilingMetric(so object, h controller, d deployment) *CeilingMetric {
	if len(so.Spec.Triggers) != 1 || len(h.Spec.Metrics) != 1 || len(so.Spec.Advanced.ScalingModifiers) != 0 || len(so.Spec.Fallback) != 0 && string(so.Spec.Fallback) != "null" {
		return nil
	}
	t, m := so.Spec.Triggers[0], h.Spec.Metrics[0]
	if t.UseCachedMetrics {
		return nil
	}
	if m.Type == "External" && t.Type != "" && t.Type != "cpu" && t.Type != "memory" && (t.MetricType == "" || t.MetricType == "AverageValue") {
		x := m.External
		if x == nil || x.Target.Type != "AverageValue" || !x.Metric.matchesOwner(so.Metadata.Name) || len(so.Status.ExternalMetricNames) != 1 || so.Status.ExternalMetricNames[0] != x.Metric.Name {
			return nil
		}
		if target := metricMilli(x.Target.AverageValue); target > 0 {
			return &CeilingMetric{Kind: externalAverage, Name: x.Metric.Name, Target: target}
		}
		return nil
	}
	container := t.Metadata["containerName"]
	x := cpuSource(m, container)
	if t.Type != "cpu" || t.MetricType != "Utilization" || x == nil || x.Name != "cpu" || x.Target.Type != "Utilization" || x.Target.AverageUtilization == nil || len(so.Status.ExternalMetricNames) != 0 {
		return nil
	}
	target, err := strconv.ParseInt(t.Metadata["value"], 10, 32)
	if err != nil || target <= 0 || target != int64(*x.Target.AverageUtilization) {
		return nil
	}
	spec := d.Spec.Template.Spec
	if len(spec.InitContainers) > 0 || len(spec.Resources) > 0 && string(spec.Resources) != "null" {
		return nil
	}
	var request int64
	for _, c := range spec.Containers {
		if container != "" && c.Name != container {
			continue
		}
		n := metricMilli(c.Resources.Requests["cpu"])
		if n == 0 || n > math.MaxInt32-request {
			return nil
		}
		request += n
	}
	if request == 0 {
		return nil
	}
	return &CeilingMetric{Kind: cpuUtilization, Name: "cpu", Container: container, Target: target, RequestMilliCPU: request}
}

func (m CeilingMetric) current(h controller, owner string) *int64 {
	if len(h.Status.CurrentMetrics) != 1 {
		return nil
	}
	row := h.Status.CurrentMetrics[0]
	if m.Kind == externalAverage {
		x := row.External
		if row.Type != "External" || x == nil || x.Metric.Name != m.Name || !x.Metric.matchesOwner(owner) {
			return nil
		}
		if n := metricMilli(x.Current.AverageValue); n > 0 {
			return &n
		}
		return nil
	}
	x := cpuSource(row, m.Container)
	if x == nil || x.Name != "cpu" || x.Current.AverageUtilization == nil {
		return nil
	}
	pct, average := int64(*x.Current.AverageUtilization), metricMilli(x.Current.AverageValue)
	// Kubernetes truncates both percentages and average millicores. Require
	// their possible usage intervals to overlap for this release's request.
	if pct <= 0 || pct > math.MaxInt32 || average <= 0 || average > math.MaxInt32 || average*100 >= (pct+1)*m.RequestMilliCPU || (average+1)*100 <= pct*m.RequestMilliCPU {
		return nil
	}
	return &pct
}

func (m CeilingMetric) replicas(n int, reading int64) (int, bool) {
	if n < 1 || int64(n) > math.MaxInt32 || reading <= 0 || reading > maxExactMetric/int64(n) || m.Target <= 0 || m.Target > maxExactMetric {
		return 0, false
	}
	upper := int64(n) * reading
	candidate := (upper-1)/m.Target + 1
	if candidate <= int64(n) || candidate > math.MaxInt32 {
		return 0, false
	}
	switch m.Kind {
	case externalAverage:
		// HPA publishes ceil(totalMilli / statusReplicas). Both ends of the
		// compatible total-demand interval must resolve to the same replica count.
		lower := upper - int64(n) + 1
		if (lower-1)/m.Target+1 != candidate {
			return 0, false
		}
	case cpuUtilization:
		// HPA omits missing Pod samples from its published percentage but can
		// dampen scale-up internally. The current TooManyReplicas reason proves
		// at least one more replica. Limit CPU to the independently supported step.
		if candidate != int64(n)+1 || m.RequestMilliCPU <= 0 {
			return 0, false
		}
	default:
		return 0, false
	}
	return int(candidate), true
}

func applyCeiling(r *Result, limited []Sample) {
	c := r.Config
	if c.MaxSafeReplicas <= c.Max {
		r.Next = "Set insights.kedify.io/max-safe-replicas to a replica count your budget and downstream service can support above the current cap."
		return
	}
	m := c.CeilingMetric
	if c.TriggerCount != 1 || m == nil {
		r.Next = "Verify a single external AverageValue metric or CPU utilization target, matching units and CPU requests."
		return
	}
	// Cover the most recent five minutes, including the observation at or
	// immediately before the boundary. Earlier uninterrupted pressure may differ.
	end := len(limited) - 1
	first := end
	for first > 0 && limited[end].At-limited[first].At < 5*time.Minute.Milliseconds() {
		first--
	}
	window := limited[first:]
	var candidate int
	var previous int64
	lastUpdate := window[0].At
	changes := 0
	for i, s := range window {
		if s.CeilingTargetVersion == 0 || s.CeilingTargetVersion != window[0].CeilingTargetVersion || s.CeilingLimitedSince <= 0 || s.CeilingLimitedSince > window[0].ReadStart {
			r.Next = "Observe the same Deployment throughout five minutes of uninterrupted HPA pressure."
			return
		}
		if s.ReadStart <= 0 || s.ReadStart > s.At || s.At-s.ReadStart > MaxGap.Milliseconds() || s.CeilingReading == nil || s.Current == nil || *s.Current != c.Max || s.Active == nil || !*s.Active {
			r.Next = "Collect the matching HPA metric while every worker is active and ready at the cap."
			return
		}
		n, ok := m.replicas(c.Max, *s.CeilingReading)
		if !ok {
			r.Next = "The per-replica reading cannot establish an exact higher count. Check its precision and target."
			if m.Kind == cpuUtilization {
				r.Next = "HPA CPU status supports a one-worker increase only when the metric agrees. Check per-Pod coverage for larger increases."
			}
			return
		}
		if i > 0 && n != candidate {
			r.Next = "The implied replica count changed during the capped window. Observe another steady period."
			return
		}
		candidate = n
		if s.At-lastUpdate > MaxGap.Milliseconds() {
			r.Next = "Confirm fresh HPA metric updates throughout five minutes at the cap."
			return
		}
		if i > 0 && *s.CeilingReading != previous {
			changes++
			lastUpdate = s.At
		}
		previous = *s.CeilingReading
	}
	if changes < 2 {
		r.Next = "Observe fresh HPA metric updates across the capped window."
		return
	}
	if candidate > c.MaxSafeReplicas {
		r.Next = fmt.Sprintf("Demand points to %d replicas, above the workload's approved ceiling of %d.", candidate, c.MaxSafeReplicas)
		return
	}
	r.Proposed = pointer(candidate)
	r.From = window[0].At
	r.Points = controllerPoints(window)
	if m.Kind == cpuUtilization {
		r.Reason = fmt.Sprintf("At %d ready replicas, CPU stayed above the %d%% target and the HPA repeatedly requested at least one more worker.", c.Max, m.Target)
	} else {
		r.Reason = fmt.Sprintf("At %d ready replicas, the HPA's per-replica metric consistently called for %d workers.", c.Max, candidate)
	}
	r.Next = fmt.Sprintf("Raise the ScaledObject maximum to %d, within the approved ceiling of %d. Review demand after the change.", candidate, c.MaxSafeReplicas)
}
