package scaling

import (
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// Limit the Prometheus case to a single named series. The owner's declaration
// supplies its units and scope; a query expression can transform either.
var prometheusSeries = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*$`)

const queryHold = "Verify that the source reports current total ready items or measured work per second for this workload, with a matching per-worker target. Ratios, cumulative counters, forecasts, substitutes and per-worker averages cannot establish a ceiling."

func queryMetric(kind string) bool {
	return kind == "metrics-api" || kind == "kedify-otel" || kind == "prometheus"
}

func validDeclaredDemand(d string) bool { return d == "ready-items" || d == "work-per-second" }

// The workload owner attests the units, scope and parallelism of this trigger
// at this ScaledObject generation. Only a fixed classification leaves the cluster.
func declaredDemand(so object, index int, t trigger) string {
	if so.Metadata.Generation < 1 {
		return ""
	}
	raw := so.Metadata.Annotations[fmt.Sprintf("insights.kedify.io/demand-%d", index)]
	generation, units, ok := strings.Cut(raw, ":")
	if !ok || generation != strconv.FormatInt(so.Metadata.Generation, 10) || !validDeclaredDemand(units) {
		return ""
	}
	switch t.Type {
	case "prometheus":
		if !prometheusSeries.MatchString(t.Metadata["query"]) || t.Metadata["ignoreNullValues"] != "false" || t.Metadata["queryParameters"] != "" {
			return ""
		}
	case "metrics-api":
		if v := t.Metadata["aggregateFromKubeServiceEndpoints"]; v != "" && v != "false" {
			return ""
		}
	case "kedify-otel":
		_, minClamp := t.Metadata["clampMin"]
		_, maxClamp := t.Metadata["clampMax"]
		op := t.Metadata["operationOverTime"]
		current := op == "" || op == "last_one" || op == "rate" && units == "work-per-second"
		if !prometheusSeries.MatchString(t.Metadata["metricQuery"]) || minClamp || maxClamp || !current {
			return ""
		}
	}
	return units
}

func rabbitReady(so object, t trigger, name string, target int64) bool {
	m := t.Metadata
	return m["mode"] == "QueueLength" && m["protocol"] == "http" && m["excludeUnacknowledged"] == "true" &&
		(m["useRegex"] == "" || m["useRegex"] == "false") && m["queueLength"] == "" &&
		m["queueName"] != "" && name == "s0-rabbitmq-"+kedaMetricReplacer.Replace(url.QueryEscape(m["queueName"])) &&
		target == metricMilli(m["value"]) && declaredDemand(so, 0, t) == "ready-items"
}

func (m CeilingMetric) hasMeasuredDemand(c Config) bool {
	switch m.Demand {
	case "rabbitmq-ready":
		return strings.HasPrefix(m.Name, "s0-rabbitmq-")
	case "redis-length":
		return strings.HasPrefix(m.Name, "s0-redis-")
	case "ready-items", "work-per-second":
		return strings.HasPrefix(m.Name, "s0-metric-api-") || m.Name == "s0-prometheus" ||
			c.Namespace != "" && c.Owner != "" && m.Name == "s0-"+c.Namespace+"-"+c.Owner
	case "":
		// Earlier snapshots explicitly attested bounded Kafka lag or a matched
		// Redis activation source. A generated metric name alone is ambiguous.
		return m.PartitionBounded && strings.HasPrefix(m.Name, "s0-kafka-") ||
			c.RedisExtension && c.Exclusive && c.Mapped && c.Metric == m.Name && c.TargetItems > 0 && int64(c.TargetItems) <= maxExactMetric/1000 && int64(c.TargetItems)*1000 == m.Target && strings.HasPrefix(m.Name, "s0-redis-")
	}
	return false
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
	"fallback":            "A fallback can substitute the reported metric. Verify independent measured demand before raising the maximum.",
	"combined-or-cached":  "Verify fresh, independently measured demand. A formula or cached reading cannot establish the per-worker requirement.",
	"redis":               "Verify that the measured Redis key counts waiting work for these consumers. A set or hash cardinality alone cannot establish work another replica can take.",
	"rabbitmq":            "Verify the ready-message count for one RabbitMQ queue, the per-worker target and whether another replica can consume it. Total messages include unacknowledged deliveries. Ratios and drain-time estimates do not count available work.",
	"nats-jetstream":      "KEDA adds pending and delivered-but-unacknowledged JetStream messages. Measure undelivered work that another consumer can take before choosing a maximum.",
	"kubernetes-workload": "The scaler counts selected Pods. Verify an independent source workload and a workers-to-source ratio. Counting the scale target can feed back on itself.",
	"selected-nodes":      "The scaler counts distinct nodes hosting selected Pods. Verify an independent source workload and a workers-to-source ratio.",
	"cron-above-max":      "The schedule requests more replicas than the configured maximum. Reconcile desiredReplicas with the owner's capacity budget and measure demand before raising the maximum.",
	"cron":                "Compare the active schedule's desiredReplicas with the maximum. Measure independent demand before choosing a higher maximum.",
	"prometheus":          "Verify a single current Prometheus series, its declared units and the per-worker target. Expressions and missing-source substitutions require independent evidence.",
	"datadog":             "Check the Datadog query's units, aggregation, source time and metricUnavailableValue. An older or substituted point cannot establish current work another replica can take.",
	"metrics-api":         queryHold,
	"kedify-otel":         queryHold,
	"kedify-predictive":   "A forecast or its high-error substitute needs an independent measured trigger supporting the same count.",
	"kafka":               kafkaHold,
	"kedify-kafka":        kafkaHold,
}

const kafkaHold = "Verify the effective Kafka lag target and partition capacity. Additional consumers need assignable partitions."
