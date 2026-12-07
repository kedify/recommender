package scaling

import (
	"encoding/json"
	"fmt"
	"math"
	"strconv"
	"time"
)

// HTTPSource identifies the effective route, rate units and serving population.
// SourceID changes with pod identity, route UID or generation. No pod or route
// labels need to leave the cluster.
type HTTPSource struct {
	SourceID string `json:"sourceID,omitempty"`
	WindowMS int64  `json:"windowMS,omitempty"`
	BucketMS int64  `json:"bucketMS,omitempty"`
	Verified bool   `json:"verified,omitempty"`
}

type HTTPDemand struct {
	HTTPSource
	At       int64    `json:"at"`
	Rate     *float64 `json:"rate,omitempty"`
	InFlight *int     `json:"inFlight,omitempty"`
}

func (d *HTTPDemand) measured() bool {
	return d != nil && d.At > 0 && d.Rate != nil && *d.Rate >= 0 && *d.Rate < maxExactMetric && !math.IsNaN(*d.Rate) && d.InFlight != nil && *d.InFlight >= 0 && *d.InFlight <= math.MaxInt32 && d.WindowMS >= d.BucketMS && d.BucketMS > 0 && d.WindowMS <= int64(math.MaxInt64/int64(time.Millisecond))
}

func latestHTTP(samples []Sample) *HTTPDemand {
	for i := len(samples) - 1; i >= 0; i-- {
		if samples[len(samples)-1].At-samples[i].At > MaxGap.Milliseconds() {
			break
		}
		if d := samples[i].HTTPDemand; d != nil {
			return d
		}
	}
	return nil
}

// HTTP readings are totals. The HPA's external AverageValue is per replica.
// Compare replica counts in the selected dimension across the capped window.
func confirmHTTP(m *CeilingMetric, window []Sample, replicas int) string {
	if m.HTTPScaler == "kedify-envoy-http" {
		return "Envoy gateway coverage is unknown. Verify which gateways report before choosing a maximum."
	}
	if m.HTTPScaler != "kedify-http" {
		return "Check a separately measured demand signal before raising the ceiling."
	}
	if m.HTTPMetric != "requestRate" && m.HTTPMetric != "concurrency" {
		return "Verify the selected HTTP metric."
	}
	var source HTTPSource
	var first, last int64
	for _, s := range window {
		d := s.HTTPDemand
		if d == nil {
			continue
		} // Collection may be slower than the controller scrape.
		if !d.measured() || len(d.SourceID) != 32 || d.At < s.At-10000 || d.At > s.At+10000 {
			return "Collect fresh request rate and in-flight requests from every serving interceptor."
		}
		if !httpCountMatches(m, d, replicas) {
			return "The reported HTTP demand and HPA readings imply different replica counts. Verify coverage and observe another steady period."
		}
		if !d.Verified {
			return "Collect fresh request rate and in-flight requests from every serving interceptor."
		}
		if first == 0 {
			first = d.At
			source = d.HTTPSource
		} else if d.HTTPSource != source || d.At <= last || d.At-last > MaxGap.Milliseconds() {
			return "Observe the same complete interceptor fleet and route throughout the capped window."
		}
		last = d.At
	}
	if first == 0 || first-window[0].At > MaxGap.Milliseconds() || window[len(window)-1].At-last > MaxGap.Milliseconds() || last-first < 4*time.Minute.Milliseconds() || last-first < source.WindowMS+source.BucketMS {
		return "Collect both HTTP readings across a complete rate window and five minutes of capped traffic."
	}
	return ""
}

func possibleHTTPIncrease(snapshot *Snapshot) bool {
	c, s := snapshot.Config, snapshot.Sample
	if c.MaxSafeReplicas <= c.Max || s.Issue != "" || !s.controllerMeasured() || !*s.Active || !s.LimitCurrent || s.Limit != "TooManyReplicas" || s.CeilingLimitedSince <= 0 || s.CeilingTargetVersion == 0 || s.CeilingReading == nil || s.Current == nil || s.ControllerDesired == nil {
		return false
	}
	if *s.Current != c.Max || *s.Ready != c.Max || *s.Desired != c.Max || *s.Pods != c.Max || *s.ControllerDesired != c.Max {
		return false
	}
	n, ok := c.CeilingMetric.replicas(c.Max, *s.CeilingReading)
	return ok && n <= c.MaxSafeReplicas && httpCountMatches(c.CeilingMetric, s.HTTPDemand, n)
}

func httpCountMatches(m *CeilingMetric, d *HTTPDemand, replicas int) bool {
	total := *d.Rate
	switch m.HTTPMetric {
	case "concurrency":
		total = float64(*d.InFlight)
	case "requestRate":
	default:
		return false
	}
	// Convert the reported thousandths per bucket before rounding to replicas.
	milli := math.Round(total * 1000)
	return m.Target > 0 && milli > 0 && milli <= maxExactMetric && math.Abs(total*1000-milli) <= 1e-5 && (int64(milli)-1)/m.Target+1 == int64(replicas)
}

func (d HTTPDemand) appendReadings(out []Reading, base Reading) []Reading {
	raw, _ := json.Marshal(d.HTTPSource)
	r := base
	r.Field = "http_observed_ms"
	r.Config = string(raw)
	r.Value = float64(d.At)
	out = append(out, r)
	if d.measured() {
		r.Config = ""
		r.Field = "http_arrivals_per_bucket"
		r.Value = *d.Rate
		out = append(out, r)
		r.Field = "http_in_flight"
		r.Value = float64(*d.InFlight)
		out = append(out, r)
	}
	return out
}

func (d *HTTPDemand) Summary() string {
	if !d.measured() {
		return "Paired HTTP measurements unavailable."
	}
	return fmt.Sprintf("%s requests per %s bucket (%s window), %d in flight.", strconv.FormatFloat(math.Round(*d.Rate*1000)/1000, 'f', -1, 64), time.Duration(d.BucketMS)*time.Millisecond, time.Duration(d.WindowMS)*time.Millisecond, *d.InFlight)
}

func httpChartPoints(samples []Sample) []Sample {
	var points []Sample
	for _, s := range samples {
		if s.HTTPDemand != nil {
			points = append(points, s)
		}
	}
	if len(points) == 0 {
		return controllerPoints(samples)
	}
	return controllerPoints(points)
}
