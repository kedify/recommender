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
	} {
		t.Run(tc.field+"="+tc.value, func(t *testing.T) {
			so, h := driverPair(t)
			so.Metadata.Generation = 1
			meta := map[string]string{"mode": "QueueLength", "protocol": "http", "excludeUnacknowledged": "true", "queueName": "work", "value": "10"}
			so.Spec.Triggers = []trigger{{Type: "rabbitmq", Metadata: meta}}
			if tc.field != "" {
				meta[tc.field] = tc.value
			}
			h.Spec.Metrics = h.Spec.Metrics[1:]
			h.Spec.Metrics[0].External.Metric.Name = "s0-rabbitmq-work"
			so.Status.ExternalMetricNames = []string{"s0-rabbitmq-work"}
			m := ceilingMetric(so, h, deployment{})
			if tc.eligible != (m != nil) || m != nil && !m.RabbitReady {
				t.Fatalf("unexpected binding %+v", m)
			}
		})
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

func TestOpaqueMetricsCannotChooseCeilings(t *testing.T) {
	for _, kind := range []string{"redis", "metrics-api", "kedify-otel", "prometheus", "datadog"} {
		so, h := driverPair(t)
		so.Spec.Triggers = so.Spec.Triggers[:1]
		so.Spec.Triggers[0].Type = kind
		h.Spec.Metrics = h.Spec.Metrics[1:]
		if ceilingMetric(so, h, deployment{}) != nil {
			t.Fatal("opaque source supplied a ceiling", kind)
		}
	}
}

func TestPairDemandIsIndependent(t *testing.T) {
	for _, tc := range []struct {
		leader, other string
		bounded       bool
		want          bool
	}{
		{"metrics-api", "kafka", true, false},
		{"redis", "kafka", true, false},
		{"kedify-otel", "cpu", false, false},
		{"kedify-predictive", "metrics-api", false, false},
		{"kedify-http", "kafka", false, false},
		{"kedify-predictive", "kafka", true, true},
		{"kafka", "metrics-api", false, true},
	} {
		signals := []DriverSignal{{Type: tc.leader, Kind: externalAverage, Target: 10000, PartitionBounded: true}, {Type: tc.other, Kind: externalAverage, Target: 10000, PartitionBounded: tc.bounded}}
		c := Config{Max: 2, Driver: &DriverConfig{Signals: signals}}
		s := Sample{DriverSelection: 1, DriverReadings: []*int64{pointer(int64(17000)), pointer(int64(17000))}}
		if pairDemandKnown(c, s) != tc.want {
			t.Errorf("%s / %s", tc.leader, tc.other)
		}
	}
}
