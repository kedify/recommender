package scaling

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
)

const (
	ScalingDriver      = "scaling-driver"
	maxDriverTriggers  = 4
	driverIncomplete   = -1
	driverUnrecognized = -2
	driverSkipped      = -3
	triggerErrorIssue  = "KEDA reports a trigger error"
)

var driverReadingFields = [...]string{"driver_reading_0", "driver_reading_1"}

// Signals retain spec.triggers order. External values use Kubernetes milli-units
// per replica. CPU and memory utilization use whole percentages of requests.
type DriverConfig struct {
	Signals []DriverSignal `json:"signals,omitempty"`
	Issue   string         `json:"issue,omitempty"`
}
type DriverSignal struct {
	Type   string `json:"type"`
	Kind   string `json:"kind"`
	Target int64  `json:"target"`
}
type DriverPeriod struct {
	From      int64 `json:"from"`
	To        int64 `json:"to"`
	Selection int   `json:"selection"` // 1-based trigger, or zero when unknown.
}
type driverBinding struct {
	signal     DriverSignal
	metric     metric
	descriptor string
}

func observeDrivers(so object, h controller) (*DriverConfig, int, []*int64) {
	cfg := &DriverConfig{}
	invalid := func(issue string) (*DriverConfig, int, []*int64) { return &DriverConfig{Issue: issue}, 0, nil }
	ts := so.Spec.Triggers
	if len(ts) < 2 || len(ts) > maxDriverTriggers {
		return invalid("Attribution supports two to four triggers.")
	}
	if len(so.Spec.Advanced.ScalingModifiers) > 0 {
		return invalid("A scaling formula combines the triggers.")
	}
	if len(so.Spec.Fallback) > 0 && string(so.Spec.Fallback) != "null" {
		return invalid("A fallback configuration can substitute a metric value.")
	}
	if len(h.Spec.Metrics) != len(ts) || len(so.Status.ExternalMetricNames) > len(ts) {
		return invalid("The triggers and generated HPA metrics do not map one to one.")
	}
	// KEDA records distinct scaler types in first-occurrence order. This also
	// catches a stale owner status after a trigger is replaced or reordered.
	var types []string
	for _, t := range ts {
		if !slices.Contains(types, t.Type) {
			types = append(types, t.Type)
		} else if t.Type != "redis" && t.Type != "metrics-api" {
			return invalid("Repeated scaler types cannot be mapped independently.")
		}
	}
	if so.Status.TriggersTypes != strings.Join(types, ",") {
		return invalid("KEDA has not confirmed the configured trigger types.")
	}
	bindings := make([]driverBinding, len(ts))
	used := make([]bool, len(ts))
	var externals int
	for i, t := range ts {
		if t.UseCachedMetrics {
			return invalid("A trigger uses a cached metric.")
		}
		matched := -1
		for j, m := range h.Spec.Metrics {
			b, ok := bindDriver(so, i, t, m)
			if !ok {
				continue
			}
			if used[j] || matched >= 0 {
				return invalid("A trigger matches multiple metric sources.")
			}
			matched = j
			bindings[i] = b
		}
		if matched < 0 {
			return invalid("A trigger could not be matched to a supported HPA metric and target.")
		}
		used[matched] = true
		cfg.Signals = append(cfg.Signals, bindings[i].signal)
		if bindings[i].metric.Type == "External" {
			externals++
		}
	}
	if externals != len(so.Status.ExternalMetricNames) {
		return invalid("The ScaledObject metric names differ from the HPA.")
	}
	// The HPA skips metric calculations at zero or when correcting replicas
	// outside its bounds. No current metrics are expected on those passes.
	// Kubernetes omits a zero currentReplicas from JSON. The explicit disabled
	// condition distinguishes that case from an incomplete status.
	if h.Status.CurrentReplicas == nil && status(h.Status.Conditions, "ScalingActive") == "False" && conditionReason(h.Status.Conditions, "ScalingActive") == "ScalingDisabled" {
		return cfg, driverSkipped, nil
	}
	if n := h.Status.CurrentReplicas; n != nil && (*n == 0 || (h.Spec.MinReplicas != nil && *n < *h.Spec.MinReplicas) || (h.Spec.MaxReplicas != nil && *n > *h.Spec.MaxReplicas)) {
		return cfg, driverSkipped, nil
	}
	if len(h.Status.CurrentMetrics) != len(ts) {
		return cfg, driverIncomplete, nil
	}
	var readings []*int64
	if len(ts) == 2 {
		readings = make([]*int64, 2)
	}
	for i, b := range bindings {
		matches := 0
		for _, row := range h.Status.CurrentMetrics {
			if v, ok := b.reading(row, so.Metadata.Name); ok {
				matches++
				if readings != nil {
					readings[i] = pointer(v)
				}
			}
		}
		if matches != 1 {
			return cfg, driverIncomplete, nil
		}
	}
	// The controller names its chosen metric before stabilization and clamping.
	// This text is not an API contract. Unknown wording never identifies a driver.
	const prefix = "the HPA was able to successfully calculate a replica count from "
	var msg string
	for _, c := range h.Status.Conditions {
		if c.Type == "ScalingActive" && c.Status == "True" && c.Reason == "ValidMetricFound" {
			msg = c.Message
		}
	}
	if h.Status.CurrentReplicas == nil || *h.Status.CurrentReplicas < 1 || h.Status.DesiredReplicas == nil || *h.Status.DesiredReplicas < 1 {
		return cfg, driverUnrecognized, nil
	}
	if status(h.Status.Conditions, "AbleToScale") != "True" {
		return cfg, driverUnrecognized, nil
	}
	switch conditionReason(h.Status.Conditions, "AbleToScale") {
	case "ReadyForNewScale", "SucceededRescale", "ScaleUpStabilized", "ScaleDownStabilized":
	default:
		return cfg, driverUnrecognized, nil
	}
	selected := 0
	for i, b := range bindings {
		if msg == prefix+b.descriptor {
			if selected != 0 {
				return cfg, driverUnrecognized, readings
			}
			selected = i + 1
		}
	}
	if selected == 0 {
		return cfg, driverUnrecognized, readings
	}
	return cfg, selected, readings
}

func bindDriver(so object, i int, t trigger, m metric) (driverBinding, bool) {
	var b driverBinding
	if len(t.Type) > 63 || !dnsName.MatchString(t.Type) {
		return b, false
	}
	b.metric = m
	if m.Type == "External" && t.Type != "memory" && t.Type != "cpu" && (t.MetricType == "" || t.MetricType == "AverageValue") {
		x := m.External
		if x == nil || x.Target.Type != "AverageValue" || !x.Metric.matchesOwner(so.Metadata.Name) || !strings.HasPrefix(x.Metric.Name, fmt.Sprintf("s%d-", i)) || !slices.Contains(so.Status.ExternalMetricNames, x.Metric.Name) {
			return b, false
		}
		target := metricMilli(x.Target.AverageValue)
		if target <= 0 || !matchesExternalSettings(i, t, x.Metric.Name, target) {
			return b, false
		}
		b.signal = DriverSignal{Type: t.Type, Kind: externalAverage, Target: target}
		b.descriptor = fmt.Sprintf("external metric %s(&LabelSelector{MatchLabels:map[string]string{scaledobject.keda.sh/name: %s,},MatchExpressions:[]LabelSelectorRequirement{},})", x.Metric.Name, so.Metadata.Name)
		return b, true
	}
	if (t.Type != "cpu" && t.Type != "memory") || t.MetricType != "Utilization" {
		return b, false
	}
	container := t.Metadata["containerName"]
	x := cpuSource(m, container)
	target, err := strconv.ParseInt(t.Metadata["value"], 10, 32)
	if x == nil || x.Name != t.Type || !slices.Contains(so.Status.ResourceMetricNames, t.Type) || x.Target.Type != "Utilization" || x.Target.AverageUtilization == nil || err != nil || target <= 0 || target != int64(*x.Target.AverageUtilization) {
		return b, false
	}
	b.signal = DriverSignal{Type: t.Type, Kind: "Utilization", Target: target}
	b.descriptor = t.Type + " resource utilization (percentage of request)"
	if container != "" {
		b.descriptor = t.Type + " container resource utilization (percentage of request)"
	}
	return b, true
}

// These two generators expose both the source identifier and scaling target on
// the owner. Check them as well as KEDA's indexed metric and reported names.
func matchesExternalSettings(index int, t trigger, name string, target int64) bool {
	var key, metric string
	switch t.Type {
	case "redis":
		key = t.Metadata["listName"]
		n, err := setting(t.Metadata, "listLength", 5)
		if err != nil || n < 1 || int64(n) > maxExactMetric/1000 || int64(n)*1000 != target {
			return false
		}
		metric = "redis-"
	case "metrics-api":
		key = t.Metadata["valueLocation"]
		if metricMilli(t.Metadata["targetValue"]) != target {
			return false
		}
		metric = "metric-api-"
	default:
		prefix := fmt.Sprintf("s%d-%s", index, t.Type)
		return name == prefix || strings.HasPrefix(name, prefix+"-")
	}
	normalized := strings.NewReplacer("/", "-", ".", "-", ":", "-", "%", "-", "(", "-", ")", "-").Replace(key)
	return key != "" && name == fmt.Sprintf("s%d-%s%s", index, metric, normalized)
}

func (b driverBinding) reading(row metric, owner string) (int64, bool) {
	if row.Type != b.metric.Type {
		return 0, false
	}
	if row.Type == "External" {
		x := row.External
		if x == nil || x.Metric.Name != b.metric.External.Metric.Name || !x.Metric.matchesOwner(owner) {
			return 0, false
		}
		n := metricMilli(x.Current.AverageValue)
		return n, n > 0 || x.Current.AverageValue == "0"
	}
	container := ""
	if b.metric.ContainerResource != nil {
		container = b.metric.ContainerResource.Container
	}
	x := cpuSource(row, container)
	if x == nil || x.Name != b.signal.Type || x.Current.AverageUtilization == nil || *x.Current.AverageUtilization < 0 {
		return 0, false
	}
	return int64(*x.Current.AverageUtilization), true
}

func driverIndex(cfg *DriverConfig, s Sample) int {
	if cfg == nil || len(cfg.Signals) < 2 || len(cfg.Signals) > maxDriverTriggers || cfg.Issue != "" || s.ControllerIssue != "" || s.DriverSelection < 1 || s.DriverSelection > len(cfg.Signals) {
		return 0
	}
	if len(cfg.Signals) == 2 && (len(s.DriverReadings) != 2 || s.DriverReadings[0] == nil || s.DriverReadings[1] == nil) {
		return 0
	}
	return s.DriverSelection
}

func driverFinding(in Input, issue string) Result {
	cfg := in.Config.Driver
	r := Result{Config: in.Config, Setting: ScalingDriver, Title: "Scaling driver", Reason: "Scaling driver unknown"}
	samples := in.Samples
	if len(samples) == 0 || len(samples) > MaxSamples {
		r.Next = "Collect a fresh, complete HPA observation."
		return r
	}
	last := samples[len(samples)-1]
	r.Latest = last
	r.Latest.DriverSelection = driverIndex(cfg, last)
	r.From, r.To = samples[0].At, last.At
	if issue != "" {
		r.Latest.DriverSelection, r.Latest.DriverReadings = 0, nil
		r.Next = issue
		if issue == triggerErrorIssue {
			r.Next += ". Restore the missing metric before comparing the triggers."
		}
		if last.ControllerIssue == "" {
			return r
		}
	}
	// Walk back only as far as the eight most recent observed periods.
	for i := len(samples) - 1; i >= 0; i-- {
		s := samples[i]
		idx := driverIndex(cfg, s)
		n := len(r.DriverHistory)
		if n > 0 && r.DriverHistory[n-1].Selection == idx && r.DriverHistory[n-1].From-s.At <= MaxGap.Milliseconds() {
			r.DriverHistory[n-1].From = s.At
			continue
		}
		if n == 8 {
			break
		}
		r.DriverHistory = append(r.DriverHistory, DriverPeriod{From: s.At, To: s.At, Selection: idx})
	}
	slices.Reverse(r.DriverHistory)
	if issue != "" {
		return r
	}
	if cfg.Issue != "" {
		r.Next = cfg.Issue
		return r
	}
	idx := driverIndex(cfg, last)
	if idx == 0 {
		r.Next = "A complete set of matching HPA readings and a recognized controller selection are required."
		if last.DriverSelection == driverSkipped {
			r.Next = "The HPA skips metric calculations at zero replicas or while correcting a replica count outside its bounds."
		}
		if last.DriverSelection == driverIncomplete {
			r.Next = "A competing trigger has a missing or invalid HPA reading."
		}
		return r
	}
	r.Reason = fmt.Sprintf("The HPA selected %s (trigger %d) for its last reported replica calculation.", cfg.Signals[idx-1].Type, idx)
	r.Next = "Other triggers can tie. Limits and stabilization can change the final replica count."
	if last.ControllerDesired != nil && *last.ControllerDesired == in.Config.Max {
		r.Next += " The HPA desired count is at the configured maximum."
	} else if last.ControllerDesired != nil && *last.ControllerDesired == in.Config.Min {
		r.Next += " The HPA desired count is at the configured minimum."
	}
	if len(cfg.Signals) == 2 {
		var values []string
		for i, m := range cfg.Signals {
			val := *last.DriverReadings[i]
			reading := fmt.Sprintf("%d%% / %d%%", val, m.Target)
			if m.Kind == externalAverage {
				reading = strconv.FormatFloat(float64(val)/1000, 'f', -1, 64) + " / " + strconv.FormatFloat(float64(m.Target)/1000, 'f', -1, 64) + " units per replica"
			}
			label := m.Type
			if cfg.Signals[0].Type == cfg.Signals[1].Type {
				label = fmt.Sprintf("%s (trigger %d)", m.Type, i+1)
			}
			values = append(values, fmt.Sprintf("%s %s", label, reading))
		}
		r.Next = "Readings against targets are " + strings.Join(values, ", ") + ". " + r.Next
	}
	return r
}
