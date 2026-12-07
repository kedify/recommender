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
