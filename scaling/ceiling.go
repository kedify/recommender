package scaling

import (
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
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
	Demand           string `json:"demand,omitempty"`
	HTTPScaler       string `json:"httpScaler,omitempty"`
	HTTPMetric       string `json:"httpMetric,omitempty"`
	PartitionBounded bool   `json:"partitionBounded,omitempty"`
	Kind             string `json:"kind"`
	Name             string `json:"name"`
	Target           int64  `json:"target"`
	Container        string `json:"container,omitempty"`
	RequestMilliCPU  int64  `json:"requestMilliCPU,omitempty"`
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

// Compare the most recent controller transition for equality across passes.
// Agent and controller clocks can differ.
func limitSince(conditions []condition) int64 {
	var active, limited, able int64
	for _, c := range conditions {
		if c.Status != "True" || c.LastTransitionTime == nil {
			continue
		}
		switch c.Type {
		case "AbleToScale":
			able = c.LastTransitionTime.UnixMilli()
		case "ScalingActive":
			active = c.LastTransitionTime.UnixMilli()
		case "ScalingLimited":
			limited = c.LastTransitionTime.UnixMilli()
		}
	}
	if active <= 0 || limited <= 0 || able <= 0 {
		return 0
	}
	return max(active, limited, able)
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

var externalMetricName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]*$`)

func (id identifier) matchesOwner(owner string) bool {
	return len(id.Name) <= 253 && externalMetricName.MatchString(id.Name) && len(id.Selector.MatchLabels) == 1 && id.Selector.MatchLabels["scaledobject.keda.sh/name"] == owner && len(id.Selector.MatchExpressions) == 0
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
	if t.UseCachedMetrics || t.Type == "kedify-predictive" || !partitionCapacityKnown(t) {
		return nil
	}
	if m.Type == "External" && t.Type != "" && t.Type != "cpu" && t.Type != "memory" && (t.MetricType == "" || t.MetricType == "AverageValue") {
		x := m.External
		if x == nil || x.Target.Type != "AverageValue" || !x.Metric.matchesOwner(so.Metadata.Name) || len(so.Status.ExternalMetricNames) != 1 || so.Status.ExternalMetricNames[0] != x.Metric.Name {
			return nil
		}
		if target := metricMilli(x.Target.AverageValue); target > 0 {
			demand := ""
			switch {
			case t.Type == "redis":
				if so.Metadata.Annotations["insights.kedify.io/queue-consumer"] != "exclusive" && declaredDemand(so, 0, t) != "ready-items" {
					return nil
				}
				demand = "redis-length"
			case t.Type == "rabbitmq":
				if !rabbitReady(so, t, x.Metric.Name, target) {
					return nil
				}
				demand = "rabbitmq-ready"
			case queryMetric(t.Type):
				demand = declaredDemand(so, 0, t)
				if demand == "" {
					return nil
				}
			case isKafkaScaler(t.Type), isHTTPScaler(t.Type):
			default:
				return nil
			}
			if t.Type != "rabbitmq" && !matchesExternalSettings(so, 0, t, x.Metric.Name, target) {
				return nil
			}
			metric := &CeilingMetric{Kind: externalAverage, Name: x.Metric.Name, Target: target, Demand: demand, PartitionBounded: isKafkaScaler(t.Type)}
			if isHTTPScaler(t.Type) {
				metric.HTTPMetric = t.Metadata["scalingMetric"]
				metric.HTTPScaler = t.Type
			}
			return metric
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
	request := cpuRequest(d, container)
	if request == 0 {
		return nil
	}
	return &CeilingMetric{Kind: cpuUtilization, Name: "cpu", Container: container, Target: target, RequestMilliCPU: request}
}

func cpuRequest(d deployment, container string) int64 {
	spec := d.Spec.Template.Spec
	if len(spec.InitContainers) > 0 || len(spec.Resources) > 0 && string(spec.Resources) != "null" {
		return 0
	}
	var request int64
	for _, c := range spec.Containers {
		if container != "" && c.Name != container {
			continue
		}
		n := metricMilli(c.Resources.Requests["cpu"])
		if n == 0 || n > math.MaxInt32-request {
			return 0
		}
		request += n
	}
	return request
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
	lower, upper, ok := externalBand(n, reading, m.Target)
	if !ok || upper <= int64(n) {
		return 0, false
	}
	switch m.Kind {
	case externalAverage:
		if lower != upper {
			return 0, false
		}
	case cpuUtilization:
		// The controller may dampen CPU scale-up when some Pod samples are
		// missing. Its current TooManyReplicas reason proves one extra worker.
		if upper != int64(n)+1 || m.RequestMilliCPU <= 0 {
			return 0, false
		}
	default:
		return 0, false
	}
	return int(upper), true
}

func applyCeiling(r *Result, limited []Sample) {
	c := r.Config
	m := c.CeilingMetric
	// Cover the most recent five minutes, including the observation at or
	// immediately before the boundary. Earlier uninterrupted pressure may differ.
	end := len(limited) - 1
	first := end
	for first > 0 && limited[end].At-limited[first].At < 5*time.Minute.Milliseconds() {
		first--
	}
	window := limited[first:]
	r.From = window[0].At
	r.Points = controllerPoints(window)
	if m != nil && isHTTPScaler(m.HTTPScaler) {
		r.Points = httpChartPoints(window)
	}
	if c.CeilingIssue != "" {
		r.Next = ceilingAdvice[c.CeilingIssue]
		if r.Next == "" {
			r.Next = "Collect a current supported demand observation before choosing a maximum."
		}
		return
	}
	if c.MaxSafeReplicas <= c.Max {
		r.Next = "Set insights.kedify.io/max-safe-replicas after checking demand, latency, quota and downstream capacity above the current cap."
		return
	}

	if c.TriggerCount == 2 {
		applyPairCeiling(r, window)
		return
	}
	if c.TriggerCount > 2 {
		r.Next = "Numeric ceilings support one or two uncached triggers. Review the HPA selection and all competing targets."
		return
	}
	// Older single-trigger observations supplied the generated name but could
	// not distinguish a forecast or attest Kafka partition capacity.
	untyped := m != nil && m.Kind == externalAverage && m.Demand == ""
	isHTTP := m != nil && (m.HTTPMetric != "" || untyped && strings.HasPrefix(m.Name, "s0-http-"))
	if isHTTP && m.HTTPScaler != "kedify-http" {
		r.Next = confirmHTTP(m, window, 0)
		return
	}
	if untyped && strings.HasPrefix(m.Name, "s0-predicted-") {
		r.Next = "A forecast alone cannot establish measured workload demand."
		return
	}
	if untyped && strings.HasPrefix(m.Name, "s0-kafka-") && !m.PartitionBounded {
		r.Next = "Verify Kafka partition capacity with a current observation before raising the ceiling."
		return
	}
	if m != nil && m.Kind == externalAverage && !isHTTP && !m.hasMeasuredDemand(c) {
		r.Next = "Collect a current observation that identifies total work available to this workload and its matching per-worker target."
		return
	}
	if c.TriggerCount != 1 || m == nil {
		r.Next = "Verify the uncached per-replica target, Kafka partition capacity or CPU requests. A lone forecast, a fallback or a scaling formula needs independent demand evidence."
		return
	}
	var candidate int
	var previous int64
	lastUpdate := window[0].At
	var rose, fell bool
	for i, s := range window {
		if s.CeilingTargetVersion == 0 || s.CeilingTargetVersion != window[0].CeilingTargetVersion || s.CeilingLimitedSince <= 0 || s.CeilingLimitedSince != window[0].CeilingLimitedSince {
			r.Next = "Observe the same Deployment across five minutes with stable HPA conditions."
			return
		}
		if s.ReadStart <= 0 || s.ReadStart > s.At || s.At-s.ReadStart > MaxGap.Milliseconds() || s.CeilingReading == nil || s.Current == nil || *s.Current != c.Max || s.Active == nil || !*s.Active {
			r.Next = "Collect the matching HPA metric while every worker is active and ready at the cap."
			if m.Kind == cpuUtilization && s.CeilingReading == nil {
				r.Next = "Check the HPA CPU average and utilization against the workload CPU requests. Verify any container-specific target."
			}
			return
		}
		n, ok := m.replicas(c.Max, *s.CeilingReading)
		if !ok {
			r.Next = "The per-replica reading cannot establish an exact higher count. Check its precision and target."
			if m.Kind == cpuUtilization {
				r.Next = "The CPU readings do not establish exactly one additional worker at this cap. Review per-Pod coverage before choosing a larger increase."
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
			rose = rose || *s.CeilingReading > previous
			fell = fell || *s.CeilingReading < previous
			lastUpdate = s.At
		}
		previous = *s.CeilingReading
	}
	if !rose || !fell {
		r.Next = "Demand moved in only one direction or stayed flat. Observe a settled window before choosing a ceiling."
		return
	}
	if candidate > c.MaxSafeReplicas {
		r.Next = fmt.Sprintf("The HPA reading implies %d replicas, above the workload's approved ceiling of %d.", candidate, c.MaxSafeReplicas)
		return
	}
	if isHTTP {
		if reason := confirmHTTP(m, window, candidate); reason != "" {
			r.Next = reason
			return
		}
	}
	r.Proposed = pointer(candidate)
	if m.Kind == cpuUtilization {
		r.Reason = fmt.Sprintf("At %d ready replicas, CPU stayed above the %d%% target and the HPA repeatedly requested at least one more worker.", c.Max, m.Target)
	} else if m.Demand == "rabbitmq-ready" {
		r.Reason = fmt.Sprintf("At %d ready replicas, ready messages in the RabbitMQ queue consistently supported %d workers at the configured per-worker target.", c.Max, candidate)
	} else if validDeclaredDemand(m.Demand) {
		r.Reason = fmt.Sprintf("At %d ready replicas, the measured total and the owner's per-worker target consistently supported %d workers (%s).", c.Max, candidate, m.Demand)
	} else {
		r.Reason = fmt.Sprintf("At %d ready replicas, the HPA's per-replica metric consistently called for %d workers.", c.Max, candidate)
	}
	r.Next = fmt.Sprintf("Raise the ScaledObject maximum to %d, within the approved ceiling of %d. Review demand after the change.", candidate, c.MaxSafeReplicas)
}
