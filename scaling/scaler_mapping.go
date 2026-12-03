package scaling

import (
	"crypto/md5" // KEDA's HTTPScaledObject name includes this checksum.
	"fmt"
	"strings"
	"unicode"
)

func knownExternalScaler(kind string) bool {
	switch kind {
	case "redis", "metrics-api", "kedify-http", "kedify-envoy-http", "kedify-otel", "kedify-predictive", "kedify-kafka", "kafka":
		return true
	}
	return false
}

var kedaMetricReplacer = strings.NewReplacer("/", "-", ".", "-", ":", "-", "%", "-", "(", "-", ")", "-")

// Match literal settings against the effective generated metric in KEDA v2.21.0-3.
// Names and source-specific metadata remain local to the observation.
func matchesExternalSettings(so object, index int, t trigger, name string, target int64) bool {
	if target <= 0 {
		return false
	}
	meta := t.Metadata
	var key, prefix string
	var threshold int64
	switch t.Type {
	case "redis":
		key, prefix, threshold = meta["listName"], "redis-", integerTarget(meta, "listLength", 5)
	case "metrics-api":
		key, prefix, threshold = meta["valueLocation"], "metric-api-", metricMilli(meta["targetValue"])
	case "kedify-predictive":
		key, prefix, threshold = meta["modelName"], "predicted-", metricMilli(meta["targetValue"])
	case "kedify-kafka", "kafka":
		key, prefix, threshold = meta["topic"], "kafka-", integerTarget(meta, "lagThreshold", 10)
		if key == "" {
			if meta["topicFromEnv"] != "" || meta["consumerGroup"] == "" {
				return false
			}
			key = meta["consumerGroup"] + "-topics"
		}
	case "kedify-otel":
		return so.Metadata.Namespace != "" && name == fmt.Sprintf("s%d-%s-%s", index, so.Metadata.Namespace, so.Metadata.Name) && target == metricMilli(meta["targetValue"])
	case "kedify-http", "kedify-envoy-http":
		var def int
		switch meta["scalingMetric"] {
		case "requestRate":
			def = 100
		case "concurrency":
		default:
			return false
		}
		hso := httpObjectName(so, t)
		return hso != "" && so.Metadata.Namespace != "" && name == fmt.Sprintf("s%d-http-%s_002F%s", index, so.Metadata.Namespace, hso) && target == integerTarget(meta, "targetValue", def)
	default:
		prefix := fmt.Sprintf("s%d-%s", index, t.Type)
		return name == prefix || strings.HasPrefix(name, prefix+"-")
	}
	return key != "" && threshold == target && name == fmt.Sprintf("s%d-%s%s", index, prefix, kedaMetricReplacer.Replace(key))
}

func integerTarget(meta map[string]string, field string, def int) int64 {
	n, err := setting(meta, field, def)
	if err != nil || n < 1 || int64(n) > maxExactMetric/1000 {
		return 0
	}
	return int64(n) * 1000
}

func httpObjectName(so object, t trigger) string {
	count := 0
	names := make(map[string]bool)
	for _, other := range so.Spec.Triggers {
		if other.Type != "kedify-http" && other.Type != "kedify-envoy-http" {
			continue
		}
		if names[other.Name] {
			return ""
		}
		names[other.Name] = true
		count++
	}
	if count == 1 {
		return so.Metadata.Name
	}
	if names[""] {
		return ""
	}
	clean := strings.ToLower(strings.Map(func(r rune) rune {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '-' {
			return r
		}
		return -1
	}, t.Name))
	hash := md5.Sum([]byte(t.Name)) // Match the operator's naming contract, not authentication.
	return fmt.Sprintf("%s-%s-%x", so.Metadata.Name, clean, hash[:4])
}
