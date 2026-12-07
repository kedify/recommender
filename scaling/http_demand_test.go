package scaling

import (
	"strings"
	"testing"
	"time"
)

// Pass through the Agent gauge representation used by the managed hourly reader.
func TestHTTPReplicaCeilingRoundTrip(t *testing.T) {
	for _, tc := range []string{"concurrency", "requestRate", "external", "above budget", "partial", "rollout", "different demand", "stale", "missing value", "lost sample", "zero"} {
		t.Run(tc, func(t *testing.T) {
			c := genericInput().Config
			c.Min = 1
			c.Max = 2
			c.MaxSafeReplicas = 4
			if tc == "above budget" {
				c.MaxSafeReplicas = 3
			}
			mode := "concurrency"
			if tc == "requestRate" {
				mode = tc
			}
			m := &CeilingMetric{HTTPScaler: "kedify-http", HTTPMetric: mode, Kind: externalAverage, Name: "s0-http", Target: 3000}
			c.CeilingMetric = m
			if tc == "external" {
				m.HTTPScaler = "kedify-envoy-http"
			}
			var rows []Reading
			for i := range 11 {
				s := controllerSample(int64(100+30*i), true, 1, 2, 2)
				s.Current = pointer(2)
				s.Limit, s.LimitCurrent = "TooManyReplicas", true
				s.CeilingTargetVersion = 1
				s.CeilingLimitedSince = 90000
				total := 10 + i%2
				s.CeilingReading = pointer(int64(total * 500))
				d := &HTTPDemand{HTTPSource: HTTPSource{SourceID: strings.Repeat("a", 32), Verified: true, WindowMS: 60000, BucketMS: 1000}, At: s.At, Rate: pointer(2.6), InFlight: pointer(total)}
				if tc == "above budget" {
					d.Verified = false
				}
				if mode == "requestRate" {
					d.Rate = pointer(float64(total) - 0.25)
					d.InFlight = pointer(1)
				}
				if i == 5 {
					switch tc {
					case "partial":
						d.Verified = false
					case "rollout":
						d.SourceID = strings.Repeat("b", 32)
					case "different demand":
						d.Verified = false
						d.InFlight = pointer(4)
					case "stale":
						d.At -= 30000
					case "missing value":
						d.InFlight = nil
					case "zero":
						d.InFlight = pointer(0)
					}
				}
				s.HTTPDemand = d
				if tc == "lost sample" && i >= 3 && i <= 6 {
					s.HTTPDemand = nil
				}
				rows = append(rows, Readings(Snapshot{Config: c, Sample: s})...)
			}
			inputs, err := Histories(rows)
			if err != nil {
				t.Fatal(err)
			}
			findings := Findings(inputs[0], time.Unix(400, 0))
			if len(findings) != 1 || findings[0].Setting != ReplicaCeiling {
				t.Fatal(findings)
			}
			r := findings[0]
			if tc == "different demand" && !strings.Contains(r.Next, "different replica counts") {
				t.Fatal(r.Next)
			}
			if tc == "above budget" && !strings.Contains(r.Next, "approved ceiling of 3") {
				t.Fatal(r.Next)
			}
			numeric := tc == "concurrency" || tc == "requestRate"
			if numeric != (r.Proposed != nil) || numeric && *r.Proposed != 4 || r.Latest.HTTPDemand == nil || tc == "external" && !strings.Contains(r.Next, "gateway coverage") {
				t.Fatal(r.Next, r.Proposed)
			}
		})
	}
}

func TestSumHTTPRequiresDistinctMatchedSources(t *testing.T) {
	now := int64(100_000)
	c := Config{OwnerUID: "owner", CeilingMetric: &CeilingMetric{HTTPScaler: "kedify-http", HTTPMetric: "concurrency", Target: 3000}}
	pods := []HTTPPod{{Name: "p1", uid: "one", started: 1}, {Name: "p2", uid: "two", started: 1}}
	row := httpRow{Key: "ns/app", OwnerUID: "owner", UID: "route", Mode: "concurrency", Generation: 2, Target: 3, WindowMS: 60000, BucketMS: 1000, Rate: pointer(2.0), InFlight: pointer(4)}
	rs := []httpResponse{{Pod: "p1", Version: 1, StartedAt: 1, At: now, Rows: []httpRow{row}}, {Pod: "p2", Version: 1, StartedAt: 1, At: now, Rows: []httpRow{row}}}
	sum := func() *HTTPDemand { return sumHTTP("ns/app", c, pods, rs, true, now) }
	rs[0].Rows[0].Gateways = &gatewayProof{Expected: []string{"gateway"}, Reported: map[string]string{"gateway": "stream"}}
	rs[0].Rows[0].ExternalAt = now
	rs[1].Rows[0].Gateways = &gatewayProof{Expected: []string{"gateway"}}
	rs[1].Rows[0].Rate = pointer(0.0)
	rs[1].Rows[0].InFlight = pointer(0)
	d := sum()
	if !d.measured() || !d.Verified || *d.InFlight != 4 || *d.Rate != 2 {
		t.Fatal(d)
	}
	rs[0].Pod = "p2"
	d = sum()
	if d != nil {
		t.Fatal(d)
	}
	rs[0].Pod = "p1"
	saved := rs[0].Rows
	rs[0].Rows = nil
	if sum() != nil {
		t.Fatal("missing row published a partial total")
	}
	rs[0].Rows = saved
	rs[0].Rows[0].UID = "new"
	if sum() != nil {
		t.Fatal("mixed route epochs")
	}
	rs[0].Rows[0].UID = "route"
	// The previous gateway disconnects. All receivers still answer but their
	// empty local queues cannot supply a measured zero for the missing gateway.
	previous := rs[0].Rows[0]
	rs[0].Rows[0] = rs[1].Rows[0]
	if sum() != nil {
		t.Fatal("missing managed gateway became a measured zero")
	}
	rs[0].Rows[0] = previous
	rs[0].Rows[0].ExternalAt = 0
	c.CeilingMetric.HTTPScaler = "kedify-envoy-http"
	if sum() != nil {
		t.Fatal("missing external flush treated as zero")
	}
	rs[0].Rows[0].ExternalAt = now - 3000
	d = sum()
	if d.Verified || d.At != now-3000 {
		t.Fatal(d)
	}
}
