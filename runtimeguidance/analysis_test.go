package runtimeguidance

import (
	"math"
	"testing"
	"time"

	"github.com/kedify/recommender/analysis"
)

const at = int64(200000000)

func target() Scope {
	return Scope{Target: analysis.Target{Namespace: "insights-step6", Name: "worker", Kind: "Deployment", Container: "app", WorkloadUID: "w", Release: "v2"}, CurrentPods: map[string]int64{"p": at - 2*Window.Milliseconds()}, At: at, Complete: true, MemoryLimitBytes: 256 << 20}
}
func series(signal string, v float64, device string) Series {
	s := Series{Namespace: "insights-step6", Container: "app", PodUID: "p", WorkloadUID: "w", Revision: "v2", Signal: signal, Source: fields[signal].source, Device: device}
	if signal == "allocation" {
		s.Profile = "nvidia.com/gpu"
	}
	if device != "" || (signal == "single_device_capacity" || signal == "representative_peak") {
		s.Profile = "A100-SXM4-80GB"
	}
	for ts := at - Window.Milliseconds(); ts <= at; ts += time.Minute.Milliseconds() {
		s.Values = append(s.Values, analysis.Sample{Timestamp: ts, Value: v})
	}
	return s
}
func jvm() []Series {
	return []Series{series("heap_used", 50<<20, ""), series("heap_committed", 72<<20, ""), series("heap_max", 128<<20, ""), series("nonheap_used", 18<<20, ""), series("direct_used", 8<<20, ""), series("gc_fraction", 0.001, ""), series("container_used", 90<<20, ""), series("container_limit", 256<<20, ""), series("container_working_set", 64<<20, "")}
}
func gpu() []Series {
	return []Series{series("allocation", 2, ""), series("utilization", 45, "GPU-a"), series("framebuffer_used", 28000, "GPU-a"), series("framebuffer_total", 81920, "GPU-a"), series("utilization", 0, "GPU-b"), series("framebuffer_used", 0, "GPU-b"), series("framebuffer_total", 81920, "GPU-b"), series("queue", 0, ""), series("throughput", 10, ""), series("single_device_capacity", 16, ""), series("exclusive", 1, "GPU-a"), series("exclusive", 1, "GPU-b"), series("representative_peak", 12, "")}
}
func TestGPUBounds(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func([]Series) []Series
		state  string
	}{
		{"supported", func(s []Series) []Series { return s }, "proposal"},
		{"memory bound", func(s []Series) []Series { s[2] = series("framebuffer_used", 75000, "GPU-a"); return s }, "held"},
		{"idle resident A100", func(s []Series) []Series { s[1] = series("utilization", 0, "GPU-a"); return s }, "held"},
		{"missing demand", func(s []Series) []Series { return s[:7] }, "held"},
		{"unrepresentative quiet period", func(s []Series) []Series { s[12] = series("representative_peak", 22, ""); return s }, "held"},
		{"historical peak below current demand", func(s []Series) []Series { s[12] = series("representative_peak", 5, ""); return s }, "held"},
		{"missing historical peak", func(s []Series) []Series { return s[:12] }, "held"},
		{"changing demand", func(s []Series) []Series { s[8].Values[6].Value = 20; return s }, "held"},
		{"partial dcgm", func(s []Series) []Series { s[4].Values = s[4].Values[14:]; return s }, "held"},
		{"time-sliced", func(s []Series) []Series { s[10] = series("exclusive", 0, "GPU-a"); return s }, "held"},
		{"unverified canary release", func(s []Series) []Series { s[9].Revision = ""; return s }, "held"},
		{"unsupported device", func(s []Series) []Series { s[1].Profile = "MIG-1g"; return s }, "held"},
		{"mixed releases", func(s []Series) []Series { s[2].Revision = "v1"; return s }, "held"},
		{"unmatched framebuffer device", func(s []Series) []Series { return append(s, series("framebuffer_used", 28000, "GPU-extra")) }, "held"},
		{"duplicate UUID", func(s []Series) []Series { return append(s, s[1]) }, "held"},
		{"invalid device capacity", func(s []Series) []Series {
			s[3] = series("framebuffer_total", float64(math.MaxInt64), "GPU-a")
			return s
		}, "held"},
		{"unknown util", func(s []Series) []Series { s[1].Values[0].Value = math.NaN(); return s }, "held"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := Analyze(target(), tc.change(gpu()))[0]
			if f.State != tc.state {
				t.Fatalf("%s: %s %v", f.State, f.Summary, f.Missing)
			}
			if f.State == "proposal" && (f.Proposed != 1 || f.ResourceHours == nil || *f.ResourceHours != 0.5) {
				t.Fatalf("proposal=%+v", f)
			}
		})
	}
}
func TestJVM(t *testing.T) {
	for _, tc := range []struct {
		name, state string
		change      func(*Scope, []Series) []Series
	}{
		{"nonheap only", "observed", func(_ *Scope, s []Series) []Series { return append(s[:4], s[5:]...) }},
		{"native measurements missing", "held", func(_ *Scope, s []Series) []Series { return append(s[:3], s[5:]...) }},
		{"page-rounded cgroup limit", "observed", func(tg *Scope, s []Series) []Series {
			tg.MemoryLimitBytes = 1e9
			s[7] = series("container_limit", 999997440, "")
			return s
		}},
		{"historical heap exceeded ceiling", "held", func(_ *Scope, s []Series) []Series { s[0].Values[2].Value = 300 << 20; return s }},
		{"historical commitment exceeded ceiling", "held", func(_ *Scope, s []Series) []Series { s[1].Values[2].Value = 300 << 20; return s }},
		{"healthy", "observed", func(_ *Scope, s []Series) []Series { return s }},
		{"pressure", "proposal", func(_ *Scope, s []Series) []Series {
			s[0] = series("heap_used", 232<<20, "")
			s[1] = series("heap_committed", 240<<20, "")
			s[2] = series("heap_max", 240<<20, "")
			s[5] = series("gc_fraction", 0.08, "")
			s[6] = series("container_used", 245<<20, "")
			s[8] = series("container_working_set", 241<<20, "")
			return s
		}},
		{"missing limit", "held", func(_ *Scope, s []Series) []Series { return s[:7] }},
		{"direct memory", "pressure", func(_ *Scope, s []Series) []Series { s[4] = series("direct_used", 118<<20, ""); return s }},
		{"reclaimable file cache", "observed", func(_ *Scope, s []Series) []Series { s[6] = series("container_used", 250<<20, ""); return s }},
		{"startup", "held", func(tg *Scope, s []Series) []Series { tg.CurrentPods["p"] = at - 50000; return s }},
		{"mismatched container limit", "held", func(tg *Scope, s []Series) []Series { tg.MemoryLimitBytes = 128 << 20; return s }},
		{"partial source", "held", func(_ *Scope, s []Series) []Series { s[6].Values = s[6].Values[:3]; return s }},
		{"missing config", "held", func(_ *Scope, s []Series) []Series { s[2] = series("heap_max", -1, ""); return s }},
		{"multiple pods", "held", func(tg *Scope, s []Series) []Series { tg.CurrentPods["p2"] = 1; return s }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			scope := target()
			input := tc.change(&scope, jvm())
			f := Analyze(scope, input)[0]
			if f.State != tc.state {
				t.Fatalf("%s: %s %v", f.State, f.Summary, f.Missing)
			}
			if tc.name == "nonheap only" && (len(f.Missing) != 1 || f.Missing[0] != "direct_used") {
				t.Fatalf("unmeasured direct memory missing from evidence: %+v", f)
			}
			if f.State == "proposal" && f.Proposed != 288<<20 {
				t.Fatal(f.Proposed)
			}
		})
	}
}

func TestResourceHoursIndependentOfDeviceFeed(t *testing.T) {
	input := gpu()
	input[1].Values[0].Value = math.NaN()
	held := Analyze(target(), input)[0]
	if held.State != "held" || held.ResourceHours == nil || *held.ResourceHours != .5 {
		t.Fatal(held)
	}
	duplicate := Analyze(target(), append(input, input[0]))[0]
	if duplicate.ResourceHours != nil {
		t.Fatal("ambiguous allocation produced resource-hours")
	}
}

func TestLowDutyCycleUsesObservedSamples(t *testing.T) {
	input := gpu()
	for i := range input[1].Values {
		input[1].Values[i].Value = 0
	}
	input[1].Values[7].Value = 75
	f := Analyze(target(), input)[0]
	for _, r := range f.Readings {
		if r.Signal == "utilization" && r.Device == "GPU-a" {
			d := r.Utilization
			if d == nil || d.IdleSamples != 15 || d.Median != 0 || d.P95 != 75 || f.State != "held" {
				t.Fatalf("incorrect sampled distribution or proposal: %+v", f)
			}
			return
		}
	}
	t.Fatal("missing device reading")
}

func TestPrometheusLeftOpenRangeAndJitter(t *testing.T) {
	input := gpu()
	for i := range input {
		before := analysis.Sample{Timestamp: at - Window.Milliseconds() - 1000, Value: input[i].Values[0].Value}
		input[i].Values = append([]analysis.Sample{before}, input[i].Values[1:]...)
		input[i].Values[4].Timestamp -= 1000
	}
	f := Analyze(target(), input)[0]
	if f.State != "proposal" || f.ResourceHours == nil || *f.ResourceHours != .5 {
		t.Fatalf("window edge: %+v", f)
	}
	input[1].Values[4].Timestamp -= 35000
	f = Analyze(target(), input)[0]
	if f.State == "proposal" {
		t.Fatal("unobserved gap accepted")
	}
}
