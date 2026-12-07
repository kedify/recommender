package scaling

import (
	"encoding/json"
	"math"
	"strings"
	"testing"
	"time"
)

func TestCeilingReplicaArithmetic(t *testing.T) {
	for _, tc := range []struct {
		name, kind      string
		n               int
		reading, target int64
		want            int
	}{
		{"four workers at 14.5 units", externalAverage, 4, 14500, 10000, 6},
		{"rounded average straddles a replica boundary", externalAverage, 4, 4, 3, 0},
		{"rounded exact boundary", externalAverage, 4, 15000, 10000, 6},
		{"CPU next worker", cpuUtilization, 2, 67, 50, 3},
		{"CPU beyond evidenced step", cpuUtilization, 4, 90, 60, 0},
		{"already within cap", externalAverage, 4, 8000, 10000, 0},
		{"unrepresentable total", externalAverage, math.MaxInt32, maxExactMetric, 1, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := CeilingMetric{Kind: tc.kind, Target: tc.target, RequestMilliCPU: 100}
			got, ok := m.replicas(tc.n, tc.reading)
			if ok != (tc.want != 0) || got != tc.want {
				t.Fatalf("got %d %v", got, ok)
			}
		})
	}
}

func TestCeilingUsesMatchingGeneratedMetric(t *testing.T) {
	for _, cpu := range []bool{false, true} {
		var so object
		so.Metadata.Name = "worker"
		so.Metadata.Generation = 1
		so.Metadata.Annotations = map[string]string{"insights.kedify.io/demand-0": "1:ready-items"}
		var h controller
		var d deployment
		if err := json.Unmarshal([]byte(`{"spec":{"template":{"spec":{"containers":[{"name":"worker","resources":{"requests":{"cpu":"100m"}}}]}}}}`), &d); err != nil {
			t.Fatal(err)
		}
		if cpu {
			so.Spec.Triggers = []trigger{{Type: "cpu", MetricType: "Utilization", Metadata: map[string]string{"value": "50", "containerName": "worker"}}}
			if err := json.Unmarshal([]byte(`{"spec":{"metrics":[{"type":"ContainerResource","containerResource":{"name":"cpu","container":"worker","target":{"type":"Utilization","averageUtilization":50}}}]},"status":{"currentMetrics":[{"type":"ContainerResource","containerResource":{"name":"cpu","container":"worker","current":{"averageUtilization":65,"averageValue":"65m"}}}]}}`), &h); err != nil {
				t.Fatal(err)
			}
		} else {
			so.Spec.Triggers = []trigger{{Type: "metrics-api", MetricType: "AverageValue", Metadata: map[string]string{"valueLocation": "depth", "targetValue": "10"}}}
			so.Status.ExternalMetricNames = []string{"s0-metric-api-depth"}
			if err := json.Unmarshal([]byte(`{"spec":{"metrics":[{"type":"External","external":{"metric":{"name":"s0-metric-api-depth","selector":{"matchLabels":{"scaledobject.keda.sh/name":"worker"}}},"target":{"type":"AverageValue","averageValue":"10"}}}]},"status":{"currentMetrics":[{"type":"External","external":{"metric":{"name":"s0-metric-api-depth","selector":{"matchLabels":{"scaledobject.keda.sh/name":"worker"}}},"current":{"averageValue":"14500m"}}}]}}`), &h); err != nil {
				t.Fatal(err)
			}
		}
		m := ceilingMetric(so, h, d)
		if m == nil || m.current(h, "worker") == nil {
			t.Fatal("missing matched reading", m)
		}
		if cpu {
			h.Status.CurrentMetrics[0].ContainerResource.Current.AverageValue = "80m"
			if m.current(h, "worker") != nil {
				t.Fatal("inconsistent CPU denominator")
			}
			d.Spec.Template.Spec.Containers[0].Resources.Requests = nil
			if ceilingMetric(so, h, d) != nil {
				t.Fatal("missing request")
			}
		} else {
			so.Spec.Triggers[0].Metadata["targetValue"] = "20"
			if ceilingMetric(so, h, d) != nil {
				t.Fatal("accepted previous generated HPA target")
			}
			so.Spec.Triggers[0].Metadata["targetValue"] = "10"
			h.Status.CurrentMetrics[0].External.Metric.Selector.MatchLabels["scaledobject.keda.sh/name"] = "other"
			if m.current(h, "worker") != nil {
				t.Fatal("unrelated status metric")
			}
			h.Spec.Metrics[0].External.Target.Type = "Value"
			if ceilingMetric(so, h, d) != nil {
				t.Fatal("absolute target treated as per-replica")
			}
			h.Spec.Metrics[0].External.Target.Type = "AverageValue"
			so.Spec.Triggers[0].UseCachedMetrics = true
			if ceilingMetric(so, h, d) != nil {
				t.Fatal("cached trigger")
			}
			so.Spec.Triggers[0].UseCachedMetrics = false
			so.Spec.Fallback = json.RawMessage(`{"replicas":3}`)
			if ceilingMetric(so, h, d) != nil {
				t.Fatal("configured fallback")
			}
			so.Spec.Fallback = nil
			so.Spec.Advanced.ScalingModifiers = map[string]any{"formula": "x*y"}
			if ceilingMetric(so, h, d) != nil {
				t.Fatal("composite metric")
			}
		}
	}
}

func TestCeilingProposalAndHoldsRoundTrip(t *testing.T) {
	for _, mode := range []string{"numeric", "legacy exclusive Redis", "legacy shared Redis", "legacy Redis target mismatch", "OTel in http namespace", "legacy rabbit ratio", "legacy untyped query", "explicit HTTP mode", "legacy http", "legacy envoy http", "legacy forecast", "legacy kafka", "rising", "falling", "shifted transition", "cpu numeric", "cpu larger", "no budget", "budget too low", "missing reading", "different demand", "frozen status", "stale latest", "wrong denominator", "two triggers", "target changed", "interrupted condition", "historical bound breaks"} {
		t.Run(mode, func(t *testing.T) {
			in := genericInput()
			c := &in.Config
			c.Max = 4
			c.MaxSafeReplicas = 7
			c.CeilingMetric = &CeilingMetric{Kind: externalAverage, Name: "s0-metric-api-depth", Target: 10000, Demand: "ready-items"}
			if mode == "OTel in http namespace" {
				c.Namespace = "http"
				c.CeilingMetric.Name = "s0-http-" + c.Owner
			}
			if strings.HasPrefix(mode, "legacy ") {
				c.CeilingMetric.Demand = ""
			}
			if strings.Contains(mode, "Redis") {
				c.CeilingMetric.Name = "s0-redis-orders"
				c.RedisExtension, c.Exclusive, c.Mapped = true, mode != "legacy shared Redis", true
				c.Metric, c.TargetItems = c.CeilingMetric.Name, 10
				if mode == "legacy Redis target mismatch" {
					c.TargetItems++
				}
			}
			if mode == "legacy rabbit ratio" {
				c.CeilingMetric.Name = "s0-rabbitmq-work"
			}
			if mode == "cpu numeric" || mode == "cpu larger" {
				c.CeilingMetric = &CeilingMetric{Kind: cpuUtilization, Name: "cpu", Target: 50, RequestMilliCPU: 100}
			}
			if mode == "explicit HTTP mode" {
				c.CeilingMetric.Name = "a-different-generated-name"
				c.CeilingMetric.HTTPMetric = "requestRate"
			}
			if mode == "legacy http" {
				c.CeilingMetric.Name = "s0-http-insights-step2-http-traffic_002Finsights-step2-http-rate"
			}
			if mode == "legacy envoy http" {
				c.CeilingMetric.Name = "s0-http-insights-step2-http-traffic_002Finsights-step2-envoy-rate"
			}
			if mode == "legacy forecast" {
				c.CeilingMetric.Name = "s0-predicted-old"
			}
			if mode == "legacy kafka" {
				c.CeilingMetric.Name = "s0-kafka-old"
			}
			if mode == "no budget" {
				c.MaxSafeReplicas = 0
			}
			if mode == "budget too low" {
				c.MaxSafeReplicas = 5
			}
			if mode == "two triggers" {
				c.TriggerCount = 2
			}
			var rows []Reading
			for i := range 11 {
				at := int64(100 + 30*i)
				s := controllerSample(at, true, at, 4, 4)
				s.CeilingTargetVersion = 123
				s.CeilingLimitedSince = 90000
				if mode == "shifted transition" && i >= 5 {
					s.CeilingLimitedSince = 95000
				}
				if mode == "target changed" && i >= 5 {
					s.CeilingTargetVersion = 124
				}
				if mode == "interrupted condition" && i >= 5 {
					s.CeilingLimitedSince = s.At
				}
				s.Limit = "TooManyReplicas"
				s.LimitCurrent = true
				s.Current = pointer(4)
				v := int64(14500 + 200*(i%2))
				switch mode {
				case "rising":
					v = 14500 + 10*int64(i)
				case "falling":
					v = 14600 - 10*int64(i)
				case "cpu numeric", "cpu larger":
					v = 56 + int64(i%2)
					if mode == "cpu larger" && i == 6 {
						v = 80
					}
				}
				if mode == "frozen status" || mode == "stale latest" && i >= 5 {
					v = 14500
				}
				if mode == "different demand" && i == 6 {
					v = 17500
				}
				if mode == "wrong denominator" && i == 5 {
					s.Current = pointer(3)
				}
				s.CeilingReading = &v
				if mode == "missing reading" && i == 4 {
					s.CeilingReading = nil
				}
				if mode == "historical bound breaks" && i == 3 {
					s.LimitCurrent = false
				}
				rows = append(rows, Readings(Snapshot{Config: *c, Sample: s})...)
			}
			histories, err := Histories(rows)
			if err != nil || len(histories) != 1 {
				t.Fatal(err)
			}
			got := Findings(histories[0], time.Unix(400, 0))
			if mode == "historical bound breaks" {
				if len(got) != 0 {
					t.Fatal(got)
				}
				return
			}
			if strings.Contains(mode, "Redis") && len(got) == 2 && got[1].Setting == "redis-activation" {
				got = got[:1]
			}
			if len(got) != 1 || got[0].Setting != ReplicaCeiling || got[0].Field != "spec.maxReplicaCount" {
				t.Fatal(got)
			}
			if mode == "numeric" || mode == "legacy exclusive Redis" || mode == "OTel in http namespace" || mode == "cpu numeric" {
				want := 6
				if mode == "cpu numeric" {
					want = 5
				}
				if got[0].Proposed == nil || *got[0].Proposed != want {
					t.Fatal(got[0].Next)
				}
			} else if got[0].Proposed != nil || got[0].Next == "" {
				t.Fatal(mode, got[0].Next)
			}
		})
	}
}

func TestCeilingPressureTransitionsAndVersion(t *testing.T) {
	for version, want := range map[string]int64{"0": 0, "+5": 0, "007": 0, "4503599627370496": maxExactMetric, "4503599627370497": 0, "122": 122} {
		if got := targetVersion(version); got != want {
			t.Errorf("%s: got %d", version, got)
		}
	}
	a, b, c := time.Unix(1, 0), time.Unix(2, 0), time.Unix(3, 0)
	conditions := []condition{{Type: "ScalingActive", Status: "True", LastTransitionTime: &a}, {Type: "ScalingLimited", Status: "True", LastTransitionTime: &b}, {Type: "AbleToScale", Status: "True", LastTransitionTime: &c}}
	if limitSince(conditions) != 3000 || limitSince(conditions[:2]) != 0 {
		t.Fatal("expected all three controller transitions")
	}
	var id identifier
	id.Name = "s0-kafka-Orders_v2"
	id.Selector.MatchLabels = map[string]string{"scaledobject.keda.sh/name": "worker"}
	if !id.matchesOwner("worker") {
		t.Fatal("exact external metric with mixed case and underscores")
	}
}

func TestSingleHTTPModeComesFromMatchedSettings(t *testing.T) {
	for _, tc := range []struct{ kind, mode string }{{"kedify-http", "requestRate"}, {"kedify-envoy-http", "concurrency"}} {
		t.Run(tc.kind, func(t *testing.T) {
			so, h := driverPair(t)
			so.Metadata.Namespace = "lab"
			so.Spec.Triggers = []trigger{{Type: tc.kind, Metadata: map[string]string{"scalingMetric": tc.mode, "targetValue": "10"}}}
			h.Spec.Metrics = h.Spec.Metrics[1:]
			ext := h.Spec.Metrics[0].External
			ext.Metric.Name = "s0-http-lab_002Fworker"
			so.Status.ExternalMetricNames = []string{ext.Metric.Name}
			if m := ceilingMetric(so, h, deployment{}); m == nil || m.HTTPMetric != tc.mode {
				t.Fatal(m)
			}
			ext.Metric.Name = "unexpected-name"
			so.Status.ExternalMetricNames[0] = ext.Metric.Name
			if m := ceilingMetric(so, h, deployment{}); m != nil {
				t.Fatalf("unrecognized HTTP name: %+v", m)
			}
		})
	}
}
