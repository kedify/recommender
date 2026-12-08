package scaling

import (
	"net/url"
	"strconv"
)

const queryHold = "Inspect the metric units and workload scope. A query result alone cannot show work an additional replica can take."

func rabbitReady(t trigger, name string, target int64) bool {
	m := t.Metadata
	return m["mode"] == "QueueLength" && m["protocol"] == "http" && m["excludeUnacknowledged"] == "true" &&
		(m["useRegex"] == "" || m["useRegex"] == "false") && m["queueLength"] == "" &&
		m["queueName"] != "" && name == "s0-rabbitmq-"+kedaMetricReplacer.Replace(url.QueryEscape(m["queueName"])) &&
		target == metricMilli(m["value"])
}

// Keep only a bounded reason code in the configuration series.
func ceilingIssue(so object) string {
	t := so.Spec.Triggers[0]
	switch {
	case len(so.Spec.Fallback) > 0 && string(so.Spec.Fallback) != "null":
		return "fallback"
	case len(so.Spec.Advanced.ScalingModifiers) > 0 || t.UseCachedMetrics:
		return "combined-or-cached"
	}
	switch t.Type {
	case "cron":
		if n, err := strconv.ParseInt(t.Metadata["desiredReplicas"], 10, 32); err == nil && n > int64(value(so.Spec.MaxReplicaCount, 100)) {
			return "cron-above-max"
		}
	case "kubernetes-workload":
		if grouped, _ := strconv.ParseBool(t.Metadata["groupByNode"]); grouped {
			return "selected-nodes"
		}
	}
	if _, known := ceilingAdvice[t.Type]; known {
		return t.Type
	}
	return ""
}

var ceilingAdvice = map[string]string{
	"invalid-capacity":    "Correct the invalid max-safe-replicas annotation before raising the maximum.",
	"fallback":            "A fallback can substitute the reported metric. Verify independent measured demand before raising the maximum.",
	"combined-or-cached":  "Verify fresh, independently measured demand. A formula or cached reading cannot establish the per-worker requirement.",
	"redis":               "Verify that the measured Redis key counts waiting work for these consumers. A set or hash cardinality alone cannot establish work another replica can take.",
	"rabbitmq":            "Verify the ready-message count for one RabbitMQ queue, the per-worker target and whether another replica can consume it. Total messages include unacknowledged deliveries. Ratios and drain-time estimates do not count available work.",
	"nats-jetstream":      "KEDA adds pending and delivered-but-unacknowledged JetStream messages. Measure undelivered work that another consumer can take before choosing a maximum.",
	"kubernetes-workload": "The scaler counts selected Pods. Verify an independent source workload and a workers-to-source ratio. Counting the scale target can feed back on itself.",
	"selected-nodes":      "The scaler counts distinct nodes hosting selected Pods. Verify an independent source workload and a workers-to-source ratio.",
	"cron-above-max":      "The schedule requests more replicas than the configured maximum. Reconcile desiredReplicas with the owner's capacity budget and measure demand before raising the maximum.",
	"cron":                "Compare the active schedule's desiredReplicas with the maximum. Measure independent demand before choosing a higher maximum.",
	"prometheus":          "Verify a single current Prometheus series, its units and the per-worker target. Expressions and missing-source substitutions require independent evidence.",
	"datadog":             "Check the Datadog query's units, aggregation, source time and metricUnavailableValue. An older or substituted point cannot establish current work another replica can take.",
	"metrics-api":         queryHold,
	"kedify-otel":         queryHold,
	"kedify-predictive":   "A forecast or its high-error substitute needs an independent measured trigger supporting the same count.",
	"kafka":               kafkaHold,
	"kedify-kafka":        kafkaHold,
}

const kafkaHold = "Verify the effective Kafka lag target and partition capacity. Additional consumers need assignable partitions."
