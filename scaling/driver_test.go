package scaling

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"
)

func driverPair(t *testing.T) (object, controller) {
	t.Helper()
	var so object
	var h controller
	for _, doc := range []struct {
		dst any
		raw string
	}{
		{&so, `{"metadata":{"name":"worker"},"spec":{"triggers":[{"type":"redis","metadata":{"listName":"queue","listLength":"10"}},{"type":"cpu","metricType":"Utilization","metadata":{"value":"50"}}]},"status":{"externalMetricNames":["s0-redis-queue"],"resourceMetricNames":["cpu"],"triggersTypes":"redis,cpu"}}`},
		{&h, `{"spec":{"minReplicas":1,"maxReplicas":5,"metrics":[{"type":"Resource","resource":{"name":"cpu","target":{"type":"Utilization","averageUtilization":50}}},{"type":"External","external":{"metric":{"name":"s0-redis-queue","selector":{"matchLabels":{"scaledobject.keda.sh/name":"worker"}}},"target":{"type":"AverageValue","averageValue":"10"}}}]},"status":{"currentReplicas":2,"desiredReplicas":2,"currentMetrics":[{"type":"External","external":{"metric":{"name":"s0-redis-queue","selector":{"matchLabels":{"scaledobject.keda.sh/name":"worker"}}},"current":{"averageValue":"0"}}},{"type":"Resource","resource":{"name":"cpu","current":{"averageUtilization":68,"averageValue":"68m"}}}],"conditions":[{"type":"ScalingActive","status":"True","reason":"ValidMetricFound","message":"the HPA was able to successfully calculate a replica count from cpu resource utilization (percentage of request)"},{"type":"AbleToScale","status":"True","reason":"ReadyForNewScale"}]}}`},
	} {
		if err := json.Unmarshal([]byte(doc.raw), doc.dst); err != nil {
			t.Fatal(err)
		}
	}
	return so, h
}
func TestDriverMatchesControllerSelectionAndEveryCompetitor(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*object, *controller)
		want   int
		issue  bool
	}{
		{"zero queue and CPU wins", func(*object, *controller) {}, 2, false},
		{"queue wins", func(_ *object, h *controller) {
			h.Status.Conditions[0].Message = "the HPA was able to successfully calculate a replica count from external metric s0-redis-queue(&LabelSelector{MatchLabels:map[string]string{scaledobject.keda.sh/name: worker,},MatchExpressions:[]LabelSelectorRequirement{},})"
		}, 1, false},
		{"changed controller text", func(_ *object, h *controller) { h.Status.Conditions[0].Message += " changed" }, driverUnrecognized, false},
		{"stale condition after scale failure", func(_ *object, h *controller) { h.Status.Conditions[1].Status = "False" }, driverUnrecognized, false},
		{"zero", func(_ *object, h *controller) {
			h.Status.CurrentReplicas = pointer(0)
			h.Status.CurrentMetrics = nil
			h.Status.Conditions[0] = condition{Type: "ScalingActive", Status: "False", Reason: "ScalingDisabled"}
		}, driverSkipped, false},
		{"zero omitted from the Kubernetes wire status", func(_ *object, h *controller) {
			var observed controller
			if err := json.Unmarshal([]byte(`{"status":{"currentMetrics":null,"desiredReplicas":0,"conditions":[{"type":"AbleToScale","status":"True","reason":"SucceededGetScale"},{"type":"ScalingActive","status":"False","reason":"ScalingDisabled"}]}}`), &observed); err != nil {
				t.Fatal(err)
			}
			h.Status = observed.Status
		}, driverSkipped, false},
		{"missing status without an explicit idle condition", func(_ *object, h *controller) {
			h.Status.CurrentReplicas = nil
			h.Status.CurrentMetrics = nil
			h.Status.Conditions = nil
		}, driverIncomplete, false},
		{"outside bounds", func(_ *object, h *controller) { h.Status.CurrentReplicas = pointer(6); h.Status.CurrentMetrics = nil }, driverSkipped, false},
		{"missing competitor", func(_ *object, h *controller) { h.Status.CurrentMetrics = h.Status.CurrentMetrics[1:] }, driverIncomplete, false},
		{"invalid competitor", func(_ *object, h *controller) { h.Status.CurrentMetrics[0].External.Current.AverageValue = "bad" }, driverIncomplete, false},
		{"duplicate metric", func(_ *object, h *controller) { h.Status.CurrentMetrics[0] = h.Status.CurrentMetrics[1] }, driverIncomplete, false},
		{"wrong selector", func(_ *object, h *controller) {
			h.Status.CurrentMetrics[0].External.Metric.Selector.MatchLabels["scaledobject.keda.sh/name"] = "other"
		}, driverIncomplete, false},
		{"reordered triggers", func(s *object, _ *controller) { slices.Reverse(s.Spec.Triggers) }, 0, true},
		{"stale KEDA status", func(s *object, _ *controller) { s.Status.TriggersTypes = "cpu,redis" }, 0, true},
		{"replaced scaler with stale generated metric", func(s *object, _ *controller) {
			s.Spec.Triggers[0].Type = "kafka"
			s.Status.TriggersTypes = "kafka,cpu"
		}, 0, true},
		{"changed queue", func(s *object, _ *controller) { s.Spec.Triggers[0].Metadata["listName"] = "changed" }, 0, true},
		{"changed queue target", func(s *object, _ *controller) { s.Spec.Triggers[0].Metadata["listLength"] = "3" }, 0, true},
		{"cached", func(s *object, _ *controller) { s.Spec.Triggers[0].UseCachedMetrics = true }, 0, true},
		{"composite", func(s *object, _ *controller) { s.Spec.Advanced.ScalingModifiers = map[string]any{"formula": "a+b"} }, 0, true},
		{"fallback", func(s *object, _ *controller) { s.Spec.Fallback = json.RawMessage(`{"replicas":3}`) }, 0, true},
		{"unknown metric type", func(_ *object, h *controller) { h.Spec.Metrics[0].Resource.Target.Type = "Value" }, 0, true},
		{"over collection bound", func(s *object, _ *controller) { s.Spec.Triggers = make([]trigger, 5) }, 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, h := driverPair(t)
			tc.change(&s, &h)
			cfg, selected, readings := observeDrivers(s, h)
			if selected != tc.want || (cfg.Issue != "") != tc.issue {
				t.Fatalf("selection %d, issue %q", selected, cfg.Issue)
			}
			if selected > 0 && (len(cfg.Signals) != 2 || cfg.Signals[0].Type != "redis" || *readings[0] != 0 || *readings[1] != 68) {
				t.Fatal(cfg, readings)
			}
		})
	}
}
func TestDriverHistoryAndWire(t *testing.T) {
	so, h := driverPair(t)
	cfg, _, reads := observeDrivers(so, h)
	in := genericInput()
	in.Config.TriggerCount = 2
	in.Config.Driver = cfg
	var rows []Reading
	for i, selected := range []int{1, 1, 2, driverIncomplete, 1} {
		at := int64(100 + 30*i)
		s := controllerSample(at, true, at, 2, 2)
		s.DriverSelection = selected
		if selected > 0 {
			s.DriverReadings = reads
		}
		for _, v := range Readings(Snapshot{Config: in.Config, Sample: s}) {
			if i == 4 && v.Field == "driver_reading_1" {
				continue
			} // Partial transport must fail closed.
			rows = append(rows, v)
		}
	}
	histories, err := Histories(rows)
	if err != nil || len(histories) != 1 {
		t.Fatal(err)
	}
	at := time.Unix(220, 0)
	got := Findings(histories[0], at)
	var driver Result
	for _, r := range got {
		if r.Setting == ScalingDriver {
			driver = r
		}
	}
	if driver.Reason != "Scaling driver unknown" || driver.Latest.DriverSelection != 0 || driver.Proposed != nil || len(driver.DriverHistory) != 3 || driver.DriverHistory[0].Selection != 1 || driver.DriverHistory[1].Selection != 2 || driver.DriverHistory[2].Selection != 0 {
		t.Fatal(driver)
	}
	if !strings.Contains(driver.Next, "matching") {
		t.Fatal(driver.Next)
	}
	good := histories[0]
	good.Samples = good.Samples[:3]
	for _, kind := range []string{"kedify-http", "kedify-envoy-http"} {
		config := *good.Config.Driver
		config.Signals = slices.Clone(config.Signals)
		config.Signals[0].Type = kind
		http := good
		http.Config.Driver = &config
		if next := driverFinding(http, "").Next; !strings.Contains(next, "can combine request rate and concurrency") {
			t.Fatal(next)
		}
	}
	r := driverFinding(good, "")
	if r.Latest.DriverSelection != 2 || !strings.Contains(r.Next, "cpu 68% / 50%") || r.Field != "" {
		t.Fatal(r)
	}
	foundStale := false
	stale := Findings(good, at.Add(10*time.Minute))
	for _, r := range stale {
		if r.Setting != ScalingDriver {
			continue
		}
		foundStale = true
		if r.Latest.DriverSelection != 0 || !strings.Contains(r.Next, "stale") {
			t.Fatal(r)
		}
	}
	if !foundStale {
		t.Fatal("missing stale driver investigation")
	}
}

func TestThreeTriggersValidateAllMetricsWithOneSelectionSample(t *testing.T) {
	so, h := driverPair(t)
	so.Spec.Triggers = append(so.Spec.Triggers, trigger{Type: "memory", MetricType: "Utilization", Metadata: map[string]string{"value": "60"}})
	so.Status.ResourceMetricNames = append(so.Status.ResourceMetricNames, "memory")
	so.Status.TriggersTypes = "redis,cpu,memory"
	var spec, current metric
	if err := json.Unmarshal([]byte(`{"type":"Resource","resource":{"name":"memory","target":{"type":"Utilization","averageUtilization":60}}}`), &spec); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(`{"type":"Resource","resource":{"name":"memory","current":{"averageUtilization":20}}}`), &current); err != nil {
		t.Fatal(err)
	}
	h.Spec.Metrics = append(h.Spec.Metrics, spec)
	h.Status.CurrentMetrics = append(h.Status.CurrentMetrics, current)
	cfg, selected, reads := observeDrivers(so, h)
	if cfg.Issue != "" || selected != 2 || reads != nil {
		t.Fatal(cfg, selected, reads)
	}
	h.Status.CurrentMetrics[2].Resource.Current.AverageUtilization = nil
	_, selected, _ = observeDrivers(so, h)
	if selected != driverIncomplete {
		t.Fatalf("incomplete competitor gave selection %d", selected)
	}
}

func TestDriverHistoryBoundsAndSplitsCollectionsAcrossGaps(t *testing.T) {
	so, h := driverPair(t)
	cfg, _, reads := observeDrivers(so, h)
	in := genericInput()
	in.Config.Driver = cfg
	in.Samples = nil
	for i := range 10 {
		in.Samples = append(in.Samples, Sample{At: int64(i+1) * 1000, DriverSelection: 1 + i%2, DriverReadings: reads})
	}
	last := in.Samples[9]
	last.At += MaxGap.Milliseconds() + 1
	in.Samples = append(in.Samples, last)
	history := driverFinding(in, "").DriverHistory
	if len(history) != 8 || history[0].From != 4000 || history[6].To != 10000 || history[7].From != last.At || history[6].Selection != history[7].Selection {
		t.Fatal(history)
	}
}

func TestSkippedAndUnhealthyDriverObservationsOnWire(t *testing.T) {
	so, h := driverPair(t)
	cfg, _, reads := observeDrivers(so, h)
	in := genericInput()
	in.Config.Driver = cfg
	s := controllerSample(100, true, 100, 2, 2)
	s.DriverSelection, s.DriverReadings, s.ControllerIssue = 2, reads, triggerErrorIssue
	var rows []Reading
	for _, r := range Readings(Snapshot{Config: in.Config, Sample: s}) {
		if strings.HasPrefix(r.Field, "driver_") {
			t.Fatal("unhealthy reading was transmitted", r)
		}
		if r.Field != "controller_state" {
			rows = append(rows, r)
		}
	}
	hist, err := Histories(rows)
	if err != nil || len(hist) != 1 || hist[0].Samples[0].DriverSelection != 0 || hist[0].Samples[0].ControllerIssue == "" {
		t.Fatal(hist, err)
	}
	s.ControllerIssue, s.DriverSelection, s.DriverReadings = "", driverSkipped, nil
	hist, err = Histories(Readings(Snapshot{Config: in.Config, Sample: s}))
	if err != nil || len(hist) != 1 {
		t.Fatal(hist, err)
	}
	r := driverFinding(hist[0], "")
	if !strings.Contains(r.Next, "skips metric calculations") || r.Latest.DriverSelection != 0 {
		t.Fatal(r)
	}
}

func TestDriverDistinguishesTwoRedisTriggers(t *testing.T) {
	so, h := driverPair(t)
	so.Spec.Triggers[1] = trigger{Type: "redis", Metadata: map[string]string{"listName": "another", "listLength": "10"}}
	so.Status.TriggersTypes = "redis"
	so.Status.ResourceMetricNames = nil
	so.Status.ExternalMetricNames = append(so.Status.ExternalMetricNames, "s1-redis-another")
	var spec, current metric
	copyMetric := func(src metric, dst *metric) {
		raw, err := json.Marshal(src)
		if err != nil {
			t.Fatal(err)
		}
		if err = json.Unmarshal(raw, dst); err != nil {
			t.Fatal(err)
		}
	}
	copyMetric(h.Spec.Metrics[1], &spec)
	copyMetric(h.Status.CurrentMetrics[0], &current)
	spec.External.Metric.Name = "s1-redis-another"
	current.External.Metric.Name = spec.External.Metric.Name
	current.External.Current.AverageValue = "1500000"
	h.Spec.Metrics[0], h.Status.CurrentMetrics[1] = spec, current
	h.Status.Conditions[0].Message = "the HPA was able to successfully calculate a replica count from external metric s1-redis-another(&LabelSelector{MatchLabels:map[string]string{scaledobject.keda.sh/name: worker,},MatchExpressions:[]LabelSelectorRequirement{},})"
	cfg, selected, reads := observeDrivers(so, h)
	in := genericInput()
	in.Config.Driver = cfg
	in.Samples = []Sample{{At: 100, DriverSelection: selected, DriverReadings: reads}}
	r := driverFinding(in, "")
	if selected != 2 || !strings.Contains(r.Next, "redis (trigger 2) 1500000 / 10") {
		t.Fatal(r)
	}
}
