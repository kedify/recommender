package scaling

import (
	"strings"
	"testing"
)

func TestRabbitMQRequiresAssignableReadyWork(t *testing.T) {
	for _, tc := range []struct {
		field, value string
		eligible     bool
	}{
		{"", "", true}, {"mode", "PublishedToDeliveredRatio", false}, {"mode", "ExpectedQueueConsumptionTime", false},
		{"excludeUnacknowledged", "false", false}, {"useRegex", "true", false}, {"useRegex", "1", false}, {"protocol", "auto", false},
		{"queueName", "other", false}, {"value", "11", false}, {"queueLength", "10", false},
		{"contract", "2:ready-items", false}, {"contract", "1:work-per-second", false}, {"contract", "", false},
	} {
		t.Run(tc.field+"="+tc.value, func(t *testing.T) {
			so, h := driverPair(t)
			so.Metadata.Generation = 1
			so.Metadata.Annotations = map[string]string{"insights.kedify.io/demand-0": "1:ready-items"}
			meta := map[string]string{"mode": "QueueLength", "protocol": "http", "excludeUnacknowledged": "true", "queueName": "work", "value": "10"}
			so.Spec.Triggers = []trigger{{Type: "rabbitmq", Metadata: meta}}
			switch tc.field {
			case "contract":
				so.Metadata.Annotations["insights.kedify.io/demand-0"] = tc.value
			case "":
			default:
				meta[tc.field] = tc.value
			}
			h.Spec.Metrics = h.Spec.Metrics[1:]
			h.Spec.Metrics[0].External.Metric.Name = "s0-rabbitmq-work"
			so.Status.ExternalMetricNames = []string{"s0-rabbitmq-work"}
			m := ceilingMetric(so, h, deployment{})
			if tc.eligible != (m != nil) || m != nil && !m.hasMeasuredDemand(Config{}) {
				t.Fatalf("unexpected binding %+v", m)
			}
		})
	}
}

func TestQueryDemandDeclaration(t *testing.T) {
	var so object
	so.Metadata.Generation = 2
	so.Metadata.Annotations = map[string]string{"insights.kedify.io/demand-1": "2:work-per-second"}
	for _, kind := range []string{"metrics-api", "kedify-otel"} {
		tr := trigger{Type: kind, Metadata: map[string]string{"metricQuery": "work"}}
		if declaredDemand(so, 1, tr) != "work-per-second" || declaredDemand(so, 0, tr) != "" {
			t.Fatal(kind)
		}
		tr.Metadata["clampMin"] = "5"
		tr.Metadata["aggregateFromKubeServiceEndpoints"] = "true"
		if declaredDemand(so, 1, tr) != "" {
			t.Fatal("accepted transformed source", kind)
		}
	}
	so.Metadata.Generation++
	if declaredDemand(so, 1, trigger{Type: "metrics-api"}) != "" {
		t.Fatal("accepted previous generation")
	}
}

func TestUnmeasuredSourceExplanations(t *testing.T) {
	for kind, want := range map[string]string{"nats-jetstream": "unacknowledged", "cron": "desiredReplicas", "kubernetes-workload": "distinct nodes", "datadog": "substituted", "prometheus": "series", "kedify-predictive": "substitute"} {
		var so object
		so.Spec.Triggers = []trigger{{Type: kind, Metadata: map[string]string{"groupByNode": "true"}}}
		if !strings.Contains(ceilingAdvice[ceilingIssue(so)], want) {
			t.Errorf("%s: %s", kind, ceilingAdvice[ceilingIssue(so)])
		}
	}
}

func TestPrometheusCeilingUsesOneDeclaredSeries(t *testing.T) {
	so, h := driverPair(t)
	so.Metadata.Generation = 3
	so.Metadata.Annotations = map[string]string{"insights.kedify.io/demand-0": "3:ready-items"}
	h.Spec.Metrics = h.Spec.Metrics[1:]
	ext := h.Spec.Metrics[0].External
	ext.Metric.Name = "s0-prometheus"
	so.Status.ExternalMetricNames = []string{ext.Metric.Name}
	for _, tc := range []struct {
		query, null, params, threshold string
		valid                          bool
	}{
		{"ready_items", "false", "", "10", true}, {"sum(ready_items)", "false", "", "10", false},
		{"ready_items", "true", "", "10", false}, {"ready_items", "false", "time=1", "10", false},
		{"ready_items", "false", "", "20", false},
	} {
		t.Run(tc.query+tc.null+tc.params+tc.threshold, func(t *testing.T) {
			so.Spec.Triggers = []trigger{{Type: "prometheus", Metadata: map[string]string{"query": tc.query, "ignoreNullValues": tc.null, "queryParameters": tc.params, "threshold": tc.threshold}}}
			m := ceilingMetric(so, h, deployment{})
			if (m != nil) != tc.valid || m != nil && !m.hasMeasuredDemand(Config{}) {
				t.Fatal(m)
			}
		})
	}
}

func TestOTelDemandOperationsAndNames(t *testing.T) {
	for _, op := range []string{"", "last_one", "rate", "avg", "min", "max", "count", "Rate"} {
		for _, units := range []string{"ready-items", "work-per-second"} {
			t.Run(op+"/"+units, func(t *testing.T) {
				so, h := driverPair(t)
				so.Metadata.Namespace, so.Metadata.Name, so.Metadata.Generation = "http", "workers.v2", 3
				so.Metadata.Annotations = map[string]string{"insights.kedify.io/demand-0": "3:" + units}
				tr := trigger{Type: "kedify-otel", Metadata: map[string]string{"metricQuery": "work", "targetValue": "10", "operationOverTime": op}}
				so.Spec.Triggers = []trigger{tr}
				h.Spec.Metrics = h.Spec.Metrics[1:]
				ext := h.Spec.Metrics[0].External
				ext.Metric.Selector.MatchLabels["scaledobject.keda.sh/name"] = so.Metadata.Name
				ext.Metric.Name = "s0-http-workers.v2"
				so.Status.ExternalMetricNames = []string{ext.Metric.Name}
				want := op == "" || op == "last_one" || op == "rate" && units == "work-per-second"
				m := ceilingMetric(so, h, deployment{})
				if (m != nil) != want || m != nil && !m.hasMeasuredDemand(Config{Namespace: so.Metadata.Namespace, Owner: so.Metadata.Name}) {
					t.Fatal(m)
				}
				ext.Metric.Name = "s1-http-workers.v2"
				so.Status.ExternalMetricNames = []string{ext.Metric.Name}
				b, ok := bindDriver(so, 1, tr, h.Spec.Metrics[0])
				if !ok || b.signal.Demand != "" {
					t.Fatal("wrong trigger index", b.signal)
				}
				so.Metadata.Annotations["insights.kedify.io/demand-1"] = "3:" + units
				b, ok = bindDriver(so, 1, tr, h.Spec.Metrics[0])
				if !ok || (b.signal.Demand == units) != want {
					t.Fatal(b.signal)
				}
			})
		}
	}
}

func TestRedisCeilingNeedsQueueEvidence(t *testing.T) {
	for _, tc := range []struct {
		exclusive, units string
		want             bool
	}{
		{"", "", false}, {"exclusive", "", true}, {"", "ready-items", true}, {"", "work-per-second", false},
	} {
		so, h := driverPair(t)
		so.Metadata.Generation = 1
		so.Metadata.Annotations = map[string]string{"insights.kedify.io/queue-consumer": tc.exclusive, "insights.kedify.io/demand-0": "1:" + tc.units}
		so.Spec.Triggers = so.Spec.Triggers[:1]
		h.Spec.Metrics = h.Spec.Metrics[1:]
		m := ceilingMetric(so, h, deployment{})
		if (m != nil) != tc.want {
			t.Fatal(tc, m)
		}
	}
}

func TestPairProofWithholdsUnverifiedSourceFromEarlierReaders(t *testing.T) {
	for _, tc := range []struct {
		name, leader, peer string
		reading, target    int64
		want               bool
	}{
		{"undeclared query leads", "metrics-api", "redis", 17000, 10000, false},
		{"undeclared query confirms forecast", "kedify-predictive", "metrics-api", 17000, 10000, false},
		{"undeclared query confirms HTTP", "kedify-http", "metrics-api", 17000, 10000, false},
		{"query narrows queue rounding", "redis", "metrics-api", 15002, 10001, false},
		{"exact queue needs no query", "redis", "metrics-api", 17000, 10000, true},
		{"undeclared Redis leads", "redis", "metrics-api", 17000, 10000, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			so, h := driverPair(t)
			so.Spec.Triggers = []trigger{{Type: tc.leader}, {Type: tc.peer}}
			cfg := Config{Max: 2, Exclusive: tc.name != "undeclared Redis leads", Driver: &DriverConfig{Signals: []DriverSignal{{Type: tc.leader, Kind: externalAverage, Target: tc.target}, {Type: tc.peer, Kind: externalAverage, Target: 10000}}}}
			s := Sample{Current: pointer(2), DriverSelection: 1, DriverReadings: []*int64{pointer(tc.reading), pointer(int64(15500))}}
			if got := pairProof(so, h, Snapshot{Config: cfg, Sample: s}); got != tc.want {
				t.Fatal(got)
			}
		})
	}
}

func TestReservedMetricNamesDoNotCarryAQueryDeclaration(t *testing.T) {
	for _, tc := range []struct {
		kind, name string
		meta       map[string]string
	}{
		{"kafka", "s0-kafka-orders", map[string]string{"topic": "orders", "lagThreshold": "10"}},
		{"kedify-predictive", "s0-predicted-orders", map[string]string{"modelName": "orders", "targetValue": "10"}},
		{"kedify-http", "s0-http-lab_002Fworker", map[string]string{"scalingMetric": "requestRate", "targetValue": "10"}},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			so, h := driverPair(t)
			so.Metadata.Namespace, so.Metadata.Generation = "lab", 1
			so.Metadata.Annotations = map[string]string{"insights.kedify.io/demand-0": "1:ready-items"}
			so.Spec.Triggers = []trigger{{Type: tc.kind, Metadata: tc.meta}}
			so.Status.ExternalMetricNames = []string{tc.name}
			h.Spec.Metrics = h.Spec.Metrics[1:]
			h.Spec.Metrics[0].External.Metric.Name = tc.name
			m := ceilingMetric(so, h, deployment{})
			if tc.kind == "kedify-predictive" {
				if m != nil {
					t.Fatal("forecast became measured demand")
				}
			} else if m == nil || m.Demand != "" {
				t.Fatal(m)
			}
			for _, d := range []string{"ready-items", "unknown"} {
				if (CeilingMetric{Name: tc.name, Demand: d}).hasMeasuredDemand(Config{Namespace: "lab", Owner: "worker"}) {
					t.Fatal("query declaration matched an unrelated generated name", d)
				}
			}
		})
	}
}

func TestPairedCompetitorEvidence(t *testing.T) {
	for _, tc := range []struct {
		leader, peer    string
		reading, target int64
		bounded         bool
		units           string
		want            bool
	}{
		{"redis", "kafka", 15002, 10001, false, "", false},
		{"redis", "kafka", 15002, 10001, true, "", true},
		{"kedify-predictive", "redis", 17000, 10000, false, "", false},
		{"kedify-predictive", "redis", 17000, 10000, false, "ready-items", true},
		{"kedify-http", "redis", 17000, 10000, false, "", false},
		{"kubernetes-workload", "redis", 17000, 10000, false, "ready-items", false},
	} {
		so, h := driverPair(t)
		so.Spec.Triggers = []trigger{{Type: tc.leader}, {Type: tc.peer}}
		cfg := Config{Max: 2, Driver: &DriverConfig{Signals: []DriverSignal{
			{Type: tc.leader, Kind: externalAverage, Target: tc.target, Demand: "ready-items"},
			{Type: tc.peer, Kind: externalAverage, Target: 10000, Demand: tc.units, PartitionBounded: tc.bounded},
		}}}
		s := Sample{Current: pointer(2), DriverSelection: 1, DriverReadings: []*int64{pointer(tc.reading), pointer(int64(15500))}}
		if got := pairProof(so, h, Snapshot{Config: cfg, Sample: s}); got != tc.want {
			t.Fatal(tc, got)
		}
	}
}
