// Copyright Kedify Inc.
// SPDX-License-Identifier: LicenseRef-Kedify-Commercial-1.0 AND LicenseRef-Kedify-Public-Source-1.0

package startup

import "testing"

func TestPostReadyReduction(t *testing.T) {
	observed := Observation{PodUID: "p", PodName: "api", RuntimeID: "run", State: "ready", StartedAt: 10000, ReadyAt: 47000, Points: 6, WindowStart: 15000, WindowEnd: 40000, SpanMS: 25000, PeakMilli: 161, MeanMilli: 158, RequestMilli: 200}
	if hold := observed.Hold(200, 50, 500); hold != "" {
		t.Fatal(hold)
	}
	for name, change := range map[string]func(*Observation){
		"crossing only":    func(o *Observation) { o.ReadyAt = 13000 },
		"short window":     func(o *Observation) { o.SpanMS = 5000; o.WindowEnd = 20000 },
		"ends after Ready": func(o *Observation) { o.WindowStart, o.WindowEnd = 23000, 48000 },
		"before start":     func(o *Observation) { o.WindowStart, o.WindowEnd = 9000, 34000 },
		"wrong duration":   func(o *Observation) { o.SpanMS = 20000 },
		"lost samples":     func(o *Observation) { o.Points = 2 },
		"restart":          func(o *Observation) { o.Restarts = 1 },
		"dependency":       func(o *Observation) { o.MeanMilli = 12 },
		"limit":            func(o *Observation) { o.PeakMilli = 500 },
		"changed request":  func(o *Observation) { o.RequestMilli = 100 },
		"timeout":          func(o *Observation) { o.State = "timeout" },
	} {
		t.Run(name, func(t *testing.T) {
			o := observed
			change(&o)
			if o.Hold(200, 50, 500) == "" {
				t.Fatal("unexpected reduction")
			}
		})
	}
	if observed.Hold(200, 250, 500) == "" {
		t.Fatal("never propose an increase")
	}
}
