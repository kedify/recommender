package scaling

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestScalerMappingMatchesEffectiveNameAndTarget(t *testing.T) {
	for _, tc := range []struct {
		kind, name string
		metadata   map[string]string
		target     int64
	}{
		{"kubernetes-workload", "s1-workload-lab", map[string]string{"value": "2.5"}, 2500},
		{"redis", "s1-redis-orders-west", map[string]string{"listName": "orders:west", "activationListLength": "1"}, 5000},
		{"kedify-http", "s1-http-lab_002Fworker", map[string]string{"scalingMetric": "requestRate"}, 100000},
		{"kedify-envoy-http", "s1-http-lab_002Fworker", map[string]string{"scalingMetric": "concurrency", "targetValue": "5"}, 5000},
		{"kedify-otel", "s1-lab-worker", map[string]string{"targetValue": "2.5", "clampMax": "90"}, 2500},
		{"kedify-predictive", "s1-predicted-orders-west", map[string]string{"modelName": "orders.west", "targetValue": "10", "activationTargetValue": "1"}, 10000},
		{"kedify-kafka", "s1-kafka-orders-west", map[string]string{"topic": "orders.west", "lagThreshold": "11", "activationLagThreshold": "1"}, 11000},
		{"kafka", "s1-kafka-consumer-topics", map[string]string{"consumerGroup": "consumer", "activationLagThreshold": "2"}, 10000},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			var so object
			so.Metadata.Namespace, so.Metadata.Name = "lab", "worker"
			trigger := trigger{Type: tc.kind, Metadata: tc.metadata}
			so.Spec.Triggers = append(so.Spec.Triggers, trigger)
			if !matchesExternalSettings(so, 1, trigger, tc.name, tc.target) || matchesExternalSettings(so, 0, trigger, tc.name, tc.target) || matchesExternalSettings(so, 1, trigger, tc.name, tc.target+1) || matchesExternalSettings(so, 1, trigger, tc.name+"-stale", tc.target) {
				t.Fatal(tc.name)
			}
		})
	}
	var so object
	so.Metadata.Name = "worker"
	a, b := trigger{Type: "kedify-http", Name: "API"}, trigger{Type: "kedify-envoy-http", Name: "B"}
	so.Spec.Triggers = []trigger{a, b}
	if got := httpObjectName(so, a); got != "worker-api-db974238" {
		t.Fatal(got)
	}
	so.Spec.Triggers[1].Name = a.Name
	if httpObjectName(so, a) != "" {
		t.Fatal("duplicate HTTP names can share a route")
	}
	so.Spec.Triggers[1].Name = ""
	if httpObjectName(so, a) != "" {
		t.Fatal("unnamed overlapping HTTP routes")
	}
}

func TestPairedCeilingThroughWire(t *testing.T) {
	for _, tc := range []struct {
		name string
		want int
	}{
		{"queue and idle HTTP", 4},
		{"undeclared Redis cardinality", 0},
		{"HTTP as the only pressure", 0},
		{"HTTP with quieter measured demand", 0},
		{"queue leads busy HTTP", 4},
		{"HTTP cannot resolve queue rounding", 0},
		{"forecast competitor cannot resolve queue rounding", 0},
		{"CPU leads HTTP within one step", 3},
		{"CPU leads HTTP above one step", 0},
		{"HTTP confirmed by measured rate", 4},
		{"Envoy HTTP confirmed by measured rate", 4},
		{"HTTP with CPU only", 0},
		{"forecast with HTTP as only witness", 0},
		{"HTTP with historical Kafka", 0},
		{"HTTP with partition-bounded Kafka", 4},
		{"uncorroborated forecast", 0},
		{"corroborated forecast", 4},
		{"forecast with historical query", 0},
		{"forecast with a quieter sibling in the same band", 0},
		{"alternating leaders", 4},
		{"tie", 4},
		{"over budget", 0},
		{"stale winner", 0},
		{"late change after a stale winner", 0},
		{"missing competitor", 0},
		{"older agent", 0},
		{"rollout", 0},
		{"condition changed", 0},
		{"conflicting leader", 0},
		{"candidate changed", 0},
		{"CPU quiet", 4},
		{"CPU drives", 3},
		{"CPU above target while external leads", 4},
		{"CPU above and external over budget", 0},
		{"CPU and external alternate between counts", 0},
		{"forecast with CPU inside tolerance", 0},
		{"idle trigger takes over", 4},
		{"unknown CPU denominator", 0},
		{"forecast first with intermittent current limit", -1},
		{"forecast second with intermittent current limit", -1},
		{"gap between fresh readings", -1},
		{"three triggers", 0},
		{"two CPU inputs", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := genericInput()
			c := &in.Config
			c.TriggerCount, c.Min, c.Max, c.MaxSafeReplicas = 2, 1, 2, 4
			c.Driver = &DriverConfig{Signals: []DriverSignal{{Type: "kafka", PartitionBounded: true, Kind: externalAverage, Target: 10000},
				{Type: "kedify-kafka", PartitionBounded: true, Kind: externalAverage, Target: 10000}}}
			if tc.name == "undeclared Redis cardinality" {
				c.Driver.Signals[0].Type = "redis"
			}
			if strings.Contains(tc.name, "HTTP") {
				c.Driver.Signals[0].Type = "kedify-http"
				if tc.name == "Envoy HTTP confirmed by measured rate" {
					c.Driver.Signals[0].Type = "kedify-envoy-http"
				}
				if tc.name == "queue and idle HTTP" || tc.name == "queue leads busy HTTP" || tc.name == "HTTP cannot resolve queue rounding" || tc.name == "forecast with HTTP as only witness" {
					c.Driver.Signals[0].Type = "kafka"
					c.Driver.Signals[1].Type = "kedify-http"
				}
				if strings.Contains(tc.name, "Kafka") {
					c.Driver.Signals[1].Type = "kedify-kafka"
					c.Driver.Signals[1].PartitionBounded = tc.name == "HTTP with partition-bounded Kafka"
				}
			}
			if strings.Contains(tc.name, "cannot resolve queue rounding") {
				c.Driver.Signals[0].Target = 10001
			}
			if tc.name == "forecast with historical query" {
				c.Driver.Signals[1].Type = "metrics-api"
			}
			if strings.Contains(tc.name, "forecast") {
				c.Driver.Signals[0].Type = "kedify-predictive"
			}
			if tc.name == "forecast competitor cannot resolve queue rounding" {
				c.Driver.Signals[0].Type = "kafka"
				c.Driver.Signals[1].Type = "kedify-predictive"
			}
			if tc.name == "forecast second with intermittent current limit" {
				c.Driver.Signals[0], c.Driver.Signals[1] = c.Driver.Signals[1], c.Driver.Signals[0]
			}
			if strings.Contains(tc.name, "CPU") {
				c.Driver.Signals[1] = DriverSignal{Type: "cpu", Kind: "Utilization", Target: 50, RequestMilliCPU: 100}
			}
			if tc.name == "two CPU inputs" {
				c.Driver.Signals[0] = c.Driver.Signals[1]
			}
			if tc.name == "over budget" || tc.name == "CPU above and external over budget" {
				c.MaxSafeReplicas = 3
			}
			if tc.name == "three triggers" {
				c.TriggerCount = 3
			}
			var rows []Reading
			for i := range 11 {
				at := int64(100 + 30*i)
				s := controllerSample(at, true, at, 2, 2)
				s.Limit = "TooManyReplicas"
				s.LimitCurrent = true
				s.Current = pointer(2)
				s.CeilingLimitedSince = 90000
				s.CeilingTargetVersion = 123
				v, w := 17500+int64(i%2)*500, int64(0)
				s.DriverSelection = 1
				switch tc.name {
				case "alternating leaders":
					if i%2 == 1 {
						v, w = 0, v
						s.DriverSelection = 2
					}
				case "HTTP cannot resolve queue rounding", "forecast competitor cannot resolve queue rounding":
					v, w = 15002+int64(i%2), 15500
				case "forecast with a quieter sibling in the same band", "HTTP with quieter measured demand", "queue leads busy HTTP":
					w = 15500 + int64(i%2)*100
				case "tie", "corroborated forecast", "forecast with historical query", "HTTP confirmed by measured rate", "Envoy HTTP confirmed by measured rate", "forecast with HTTP as only witness", "HTTP with historical Kafka", "HTTP with partition-bounded Kafka":
					w = v
				case "forecast first with intermittent current limit", "forecast second with intermittent current limit":
					// The five-minute scale-down history can keep the HPA capped after
					// both current readings have returned inside its tolerance.
					v, w = 10200+int64(i%2)*200, 10500+int64(i%2)*200
					s.LimitCurrent = i%8 == 0
					if s.LimitCurrent {
						v = 12500
					}
					if tc.name == "forecast second with intermittent current limit" {
						v, w = w, v
						if s.LimitCurrent {
							s.DriverSelection = 2
						}
					}
				case "gap between fresh readings":
					if i >= 3 && i <= 5 {
						continue
					}
				case "late change after a stale winner":
					if i >= 2 && i <= 5 {
						v = 17500
					}
				case "stale winner":
					v = 17500
					w = int64(i % 2)
				case "CPU leads HTTP within one step", "CPU leads HTTP above one step":
					s.DriverSelection = 2
					w = 60 + int64(i%2)
					if tc.name == "CPU leads HTTP within one step" {
						v = 12500
					}
				case "CPU quiet", "HTTP with CPU only":
					w = 45
				case "forecast with CPU inside tolerance":
					v = 12200 + int64(i%2)*300
					w = 51 + int64(i%2)
				case "CPU and external alternate between counts":
					w = 61 + int64(i%2)
					if i%2 == 1 {
						v = 0
						s.DriverSelection = 2
					}
				case "idle trigger takes over":
					if i >= 6 {
						v, w = 0, v
						s.DriverSelection = 2
					}
				case "CPU above target while external leads", "CPU above and external over budget":
					w = 60
				case "CPU drives", "unknown CPU denominator", "two CPU inputs":
					s.DriverSelection = 2
					v = 0
					w = 60 + int64(i%2)
					if tc.name == "unknown CPU denominator" {
						c.Driver.Signals[1].RequestMilliCPU = 0
					}
				case "rollout":
					if i >= 6 {
						s.CeilingTargetVersion++
					}
				case "condition changed":
					if i >= 6 {
						s.CeilingLimitedSince++
					}
				case "candidate changed":
					if i == 4 {
						v = 22000
					}
				case "older agent":
					s.CeilingTargetVersion = 0
					s.CeilingLimitedSince = 0
				case "conflicting leader":
					s.DriverSelection = 2
				}
				s.DriverReadings = []*int64{&v, &w}
				if tc.name == "missing competitor" && i == 5 {
					s.DriverReadings[1] = nil
				}
				rows = append(rows, Readings(Snapshot{Config: *c, Sample: s})...)
			}
			inputs, err := Histories(rows)
			if err != nil || len(inputs) != 1 {
				t.Fatal(err)
			}
			for _, r := range Findings(inputs[0], time.Unix(400, 0)) {
				if r.Setting != ReplicaCeiling {
					continue
				}
				if tc.want < 0 {
					t.Fatal("incomplete pressure window produced a ceiling finding", r)
				}
				if r.Field != "spec.maxReplicaCount" || r.Next == "" {
					t.Fatal(r.Field, r.Next)
				}
				if tc.want == 0 {
					if r.Proposed != nil {
						t.Fatalf("unexpected %d", *r.Proposed)
					}
				} else if r.Proposed == nil || *r.Proposed != tc.want {
					t.Fatal(r.Next)
				}
				return
			}
			if tc.want >= 0 {
				t.Fatal("missing ceiling review")
			}
		})
	}
}

func TestPairEvidenceAmbiguity(t *testing.T) {
	for _, tc := range []struct {
		fallback string
		reading  int64
		want     bool
	}{{"", 0, false},
		{"", 1000, true}, {"0.0", 1000, true},
		{"3.001", 1501, false},
		{"3.001", 1502, true},
		{"invalid", 1501, false}} {
		tr := trigger{Type: "kedify-predictive", Metadata: map[string]string{"highMapeDefaultReturnValue": tc.fallback}}
		if measuredForecast(tr, tc.reading, 2) != tc.want {
			t.Fatal(tc)
		}
	}
	c := Config{Max: 4, Driver: &DriverConfig{Signals: []DriverSignal{{Type: "kafka", Kind: externalAverage, Target: 3},
		{Type: "kedify-kafka", Kind: externalAverage, Target: 2}}}}
	v, w := int64(4), int64(0)
	s := Sample{DriverSelection: 1, DriverReadings: []*int64{&v, &w}}
	if _, ok := pairReplicas(c, s); ok {
		t.Fatal("rounded winner permits five or six replicas")
	}
	w = 4
	s.DriverSelection = 2
	if _, ok := pairReplicas(c, s); ok {
		t.Fatal("second metric straddles the leading band")
	}
	// The second trigger also straddles a boundary until an exact higher band is configured.
	c.Driver.Signals[1].Target = 1000
	w = 2000
	if got, ok := pairReplicas(c, s); !ok || got != 8 {
		t.Fatal(got, ok)
	}
}

func TestPairCollectionRequiresVerifiedDenominators(t *testing.T) {
	so, h := driverPair(t)
	driver, selected, readings := observeDrivers(so, h)
	driver.Signals[1].RequestMilliCPU = 100
	snap := Snapshot{Config: Config{Max: 2, Driver: driver}, Sample: Sample{Current: pointer(2), DriverSelection: selected, DriverReadings: readings}}
	if !pairProof(so, h, snap) {
		t.Fatal("valid CPU percentage and absolute average")
	}
	h.Status.CurrentMetrics[1].Resource.Current.AverageValue = "80m"
	if pairProof(so, h, snap) {
		t.Fatal("mismatched CPU denominator")
	}
	h.Status.CurrentMetrics[1].Resource.Current.AverageValue = "0"
	h.Status.CurrentMetrics[1].Resource.Current.AverageUtilization = pointer(0)
	snap.Sample.DriverReadings[1] = pointer(int64(0))
	if !pairProof(so, h, snap) {
		t.Fatal("known zero CPU is a valid competitor")
	}
	so.Spec.Triggers[0].Type = "kedify-kafka"
	so.Spec.Triggers[0].Metadata = map[string]string{"allowIdleConsumers": "true"}
	if !pairProof(so, h, snap) {
		t.Fatal("idle-consumer competitor must not veto a named measured winner")
	}
	snap.Sample.DriverSelection = 1
	if pairProof(so, h, snap) {
		t.Fatal("unknown partition headroom")
	}
}

func observeCappedPair(t *testing.T, so object, h controller, budget bool) Snapshot {
	t.Helper()
	const version = "v2.21.2-0"
	if budget {
		so.Metadata.Annotations = map[string]string{"insights.kedify.io/max-safe-replicas": "4"}
	}
	now := time.Unix(1000, 0)
	so.Metadata.Namespace = "insights-step2"
	so.Metadata.UID = "owner"
	so.Spec.ScaleTargetRef = ref{Name: "worker"}
	so.Spec.MaxReplicaCount = pointer(2)
	so.Status.HpaName = "keda-hpa-worker"
	so.Status.Conditions = []condition{{Type: "Ready", Status: "True"}, {Type: "Active", Status: "True"}, {Type: "Paused", Status: "False"}, {Type: "Fallback", Status: "False"}}
	h.Metadata = meta{Name: so.Status.HpaName, UID: "hpa", OwnerReferences: []ownerRef{{APIVersion: "keda.sh/v1alpha1", Kind: "ScaledObject", Name: "worker", UID: "owner", Controller: true}}, Labels: map[string]string{"app.kubernetes.io/managed-by": "keda-operator", "app.kubernetes.io/version": version}}
	h.Spec.ScaleTargetRef = ref{APIVersion: "apps/v1", Kind: "Deployment", Name: "worker"}
	h.Spec.MaxReplicas = pointer(2)
	h.Status.Conditions = append(h.Status.Conditions, condition{Type: "ScalingLimited", Status: "True", Reason: "TooManyReplicas"})
	for i := range h.Status.Conditions {
		h.Status.Conditions[i].LastTransitionTime = &now
	}
	snap := Snapshot{Config: Config{Namespace: so.Metadata.Namespace, Owner: "worker", OwnerUID: "owner", Target: "worker", OperatorUID: "op", TriggerCount: 2, Driver: &DriverConfig{}}}
	reads := 0
	read := func(_ context.Context, resource string, out any) error {
		reads++
		if !strings.HasSuffix(resource, "/deployments/worker") {
			t.Fatalf("unexpected read %s", resource)
		}
		return json.Unmarshal([]byte(`{"metadata":{"uid":"target","generation":1,"resourceVersion":"123","annotations":{"deployment.kubernetes.io/revision":"1"}},"spec":{"replicas":2,"selector":{"matchLabels":{"app":"worker"}},"template":{"spec":{"containers":[{"name":"worker","resources":{"requests":{"cpu":"100m"}}}]}}},"status":{"observedGeneration":1,"replicas":2,"updatedReplicas":2,"readyReplicas":2}}`), out)
	}
	issue := observe(t.Context(), read, &snap, so, []object{so}, []controller{h}, nil, version, func() time.Time { return now })
	if issue != "" || reads != 1 || snap.Config.CeilingMetric != nil || len(snap.Sample.DriverReadings) != 2 {
		t.Fatal(issue, reads, snap)
	}
	return snap
}

func TestObserveAttestsBothExistingHPAReadings(t *testing.T) {
	so, h := driverPair(t)
	for _, budget := range []bool{true, false} {
		snap := observeCappedPair(t, so, h, budget)
		if snap.Sample.DriverSelection != 2 {
			t.Fatal(snap.Sample.DriverSelection)
		}
		if snap.Sample.CeilingTargetVersion != 123 || snap.Sample.CeilingLimitedSince != time.Unix(1000, 0).UnixMilli() || snap.Config.Driver.Signals[1].RequestMilliCPU != 100 {
			t.Fatal(budget, snap)
		}
	}
}

func TestHTTPKafkaPartitionEvidenceCollection(t *testing.T) {
	for _, tc := range []struct {
		first, second, allowIdle string
		index                    int
		bounded                  bool
	}{
		{"kedify-http", "kafka", "", 1, true}, {"kedify-http", "kafka", "true", 1, false},
		{"kedify-kafka", "kedify-envoy-http", "false", 0, true}, {"redis", "kafka", "", 1, true},
	} {
		t.Run(tc.first+"-"+tc.second+"-"+tc.allowIdle, func(t *testing.T) {
			so, h := driverPair(t)
			so.Status.TriggersTypes = tc.first + "," + tc.second
			so.Status.ExternalMetricNames = nil
			so.Status.ResourceMetricNames = nil
			h.Spec.Metrics = nil
			h.Status.CurrentMetrics = nil
			for i, kind := range []string{tc.first, tc.second} {
				_, template := driverPair(t)
				spec, current := template.Spec.Metrics[1], template.Status.CurrentMetrics[0]
				meta := map[string]string{}
				suffix := ""
				switch kind {
				case "redis":
					meta["listName"], meta["listLength"] = "queue", "10"
					suffix = "redis-queue"
				case "kedify-http", "kedify-envoy-http":
					meta["scalingMetric"], meta["targetValue"] = "requestRate", "10"
					suffix = "http-insights-step2_002Fworker"
				case "kafka", "kedify-kafka":
					meta["topic"], meta["lagThreshold"], meta["allowIdleConsumers"] = "orders", "10", tc.allowIdle
					suffix = "kafka-orders"
				}
				name := fmt.Sprintf("s%d-%s", i, suffix)
				spec.External.Metric.Name, current.External.Metric.Name = name, name
				current.External.Current.AverageValue = "17"
				so.Spec.Triggers[i] = trigger{Type: kind, Metadata: meta}
				so.Status.ExternalMetricNames = append(so.Status.ExternalMetricNames, name)
				h.Spec.Metrics = append(h.Spec.Metrics, spec)
				h.Status.CurrentMetrics = append(h.Status.CurrentMetrics, current)
			}
			h.Status.Conditions[0].Message = "the HPA was able to successfully calculate a replica count from external metric " + so.Status.ExternalMetricNames[0] + "(&LabelSelector{MatchLabels:map[string]string{scaledobject.keda.sh/name: worker,},MatchExpressions:[]LabelSelectorRequirement{},})"
			snap := observeCappedPair(t, so, h, true)
			signals := snap.Config.Driver.Signals
			if snap.Sample.DriverSelection != 1 || signals[tc.index].PartitionBounded != tc.bounded || signals[1-tc.index].PartitionBounded {
				t.Fatal(snap.Config.Driver, snap.Sample.DriverSelection)
			}
		})
	}
}

func TestInvalidCapacityIsDifferentFromOmitted(t *testing.T) {
	so, h := driverPair(t)
	for _, raw := range []string{"", "zero", "0", "-2", "99999999999999999999"} {
		so.Metadata.Annotations = map[string]string{"insights.kedify.io/max-safe-replicas": raw}
		snap := observeCappedPair(t, so, h, false)
		if snap.Config.CeilingIssue != "invalid-capacity" || snap.Config.MaxSafeReplicas != 0 {
			t.Fatal(raw, snap.Config)
		}
	}
}
