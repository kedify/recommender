package runtimeguidance

import (
	"math"
	"slices"
	"strings"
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
		s.GPUInventory = DedicatedGPUInventory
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
func pressuredJVM() []Series {
	s := jvm()
	s[0] = series("heap_used", 232<<20, "")
	s[1] = series("heap_committed", 240<<20, "")
	s[2] = series("heap_max", 240<<20, "")
	s[5] = series("gc_fraction", 0.08, "")
	s[6] = series("container_used", 245<<20, "")
	s[8] = series("container_working_set", 241<<20, "")
	return s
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
			if f.State != tc.state || (f.TrialConfidence != nil) != (tc.state == "proposal") {
				t.Fatalf("%s: %s %v", f.State, f.Summary, f.Missing)
			}
			if f.State == "proposal" && (f.Proposed != 1 || f.ResourceHours == nil || *f.ResourceHours != 0.5) {
				t.Fatalf("proposal=%+v", f)
			}
		})
	}
}

// Use the measured Tesla T4 profile and capacity, with synthetic serving and
// ownership inputs for the positive case.
func t4Canary() []Series {
	input := gpu()
	for i := range input {
		if input[i].Profile == "A100-SXM4-80GB" {
			input[i].Profile = "Tesla T4"
		}
		for j := range input[i].Values {
			if input[i].Signal == "framebuffer_total" {
				input[i].Values[j].Value = 15360
			} else if input[i].Signal == "framebuffer_used" && input[i].Device == "GPU-a" {
				input[i].Values[j].Value = 4096
			}
		}
	}
	return input
}

func TestDedicatedNVIDIACanary(t *testing.T) {
	for _, tc := range []struct {
		name   string
		modify func([]Series)
		hold   string
	}{
		{"two matched Tesla T4s", func([]Series) {}, ""},
		{"legacy inventory", func(input []Series) { input[0].GPUInventory = "" }, "current Kubernetes check for dedicated NVIDIA resources"},
		{"unrecognized inventory", func(input []Series) { input[0].GPUInventory = "something-else" }, "current Kubernetes check for dedicated NVIDIA resources"},
		{"unqualified hardware", func(input []Series) {
			for i := range input {
				if input[i].Profile == "Tesla T4" {
					input[i].Profile = "L4"
				}
			}
		}, "verified model and framebuffer capacity"},
		{"A100 trial for T4 workload", func(input []Series) { input[9].Profile = "A100-SXM4-80GB" }, "trial and demand history for the same GPU model"},
		{"A100 peak for T4 workload", func(input []Series) { input[12].Profile = "A100-SXM4-80GB" }, "trial and demand history for the same GPU model"},
		{"T4 capacity disagreement", func(input []Series) { input[6].Values[2].Value = 16384 }, "verified model and framebuffer capacity"},
		{"mixed qualified siblings", func(input []Series) {
			for i, orig := range gpu() {
				if orig.Device == "GPU-b" {
					input[i] = orig
				}
			}
		}, "two identical NVIDIA device profiles and capacities"},
		{"resident idle sibling", func(input []Series) { input[5].Values[6].Value = 232.875 }, "one unused and one active device"},
		{"AMD resource with NVIDIA canary", func(input []Series) { input[0].Profile = "amd.com/gpu" }, "consistent GPU vendor"},
		{"AMD partition with NVIDIA canary", func(input []Series) { input[0].Profile = "amd.com/cpx_nps4" }, "whole AMD GPU allocation"},
		{"AMD source with NVIDIA canary", func(input []Series) { input[1].Source = amdDeviceMetrics }, "whole AMD GPU allocation"},
		{"unknown resource", func(input []Series) { input[0].Profile = "" }, "dedicated whole-device allocation"},
		{"dynamic resource claim", func(input []Series) { input[0].Profile = "dra" }, "dedicated whole-device allocation"},
		{"mixed resources", func(input []Series) { input[0].Profile = "mixed" }, "dedicated whole-device allocation"},
		{"three allocated GPUs", func(input []Series) {
			for i := range input[0].Values {
				input[0].Values[i].Value = 3
			}
		}, "requires two allocated NVIDIA GPUs"},
		{"count changed", func(input []Series) { input[0].Values[0].Value = 3 }, "requires two allocated NVIDIA GPUs"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := t4Canary()
			tc.modify(input)
			f := Analyze(target(), input)[0]
			if tc.hold == "" {
				if f.State != "proposal" || f.Original != 2 || f.Proposed != 1 || !strings.Contains(f.Summary, "Tesla T4") {
					t.Fatal(f)
				}
			} else if f.State != "held" || f.Proposed != 0 || !strings.Contains(f.Summary+" "+strings.Join(f.Missing, ", "), tc.hold) {
				t.Fatalf("want hold %q, got %s (%v)", tc.hold, f.Summary, f.Missing)
			}
		})
	}
}

func TestSingleDeviceObservation(t *testing.T) {
	for _, tc := range []struct {
		profile     string
		residentMiB float64
		totalMiB    float64
		reason      string
	}{
		{"A100-SXM4-80GB", 28 * 1024, 81920, "still holds framebuffer memory"},
		{"Tesla T4", 232.875, 15360, "requires two allocated NVIDIA GPUs"},
	} {
		s := []Series{series("allocation", 1, ""), series("utilization", 0, "GPU-a"), series("framebuffer_used", tc.residentMiB, "GPU-a"), series("framebuffer_total", tc.totalMiB, "GPU-a")}
		for i := 1; i < len(s); i++ {
			s[i].Profile = tc.profile
		}
		f := Analyze(target(), s)[0]
		if f.State != "held" || f.Proposed != 0 || !strings.Contains(f.Summary, tc.reason) {
			t.Fatalf("%s: %+v", tc.profile, f)
		}
	}
}

func TestAMDObservations(t *testing.T) {
	amd := func(pod, device string) []Series {
		data := []Series{series("allocation", 1, ""), series("utilization", 0, device), series("framebuffer_used", 500, device), series("framebuffer_total", 192*1024, device)}
		for i := range data {
			data[i].PodUID = pod
			data[i].Profile = "AMD Instinct MI300X"
			data[i].Source = amdDeviceMetrics
		}
		data[0].Source, data[0].Profile = "kubernetes", "amd.com/gpu"
		return data
	}
	for _, tc := range []struct {
		name     string
		input    []Series
		workers  int
		observed bool
	}{
		{"whole AMD device", amd("p", "one"), 1, true},
		{"missing memory", amd("p", "one")[:2], 1, false},
		{"unattributed", amd("p", ""), 1, false},
		{"distinct workers", append(amd("p", "one"), amd("q", "two")...), 2, true},
		{"shared UUID", append(amd("p", "one"), amd("q", "one")...), 2, false},
		{"reported nonexclusive assignment", append(amd("p", "one"), series("exclusive", 0, "one")), 1, false},
		{"unobserved worker", amd("p", "one"), 2, false},
		{"conflicting duplicate", append(amd("p", "one"), series("utilization", 10, "one")), 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			scope := target()
			if tc.workers == 2 {
				scope.CurrentPods["q"] = scope.CurrentPods["p"]
			}
			f := Analyze(scope, tc.input)[0]
			if (f.State == "observed") != tc.observed || f.Proposed != 0 || f.Original != 0 {
				t.Fatal(f)
			}
			if !tc.observed && f.ResourceHours != nil {
				t.Fatalf("held AMD inputs cannot establish whole-device hours: %v", *f.ResourceHours)
			}
			if tc.observed {
				if f.ResourceHours == nil || *f.ResourceHours != .25*float64(tc.workers) {
					t.Fatal(f.ResourceHours)
				}
				for _, r := range f.Readings {
					if r.Source != "kubernetes" && r.Source != amdDeviceMetrics {
						t.Fatal(r.Source)
					}
				}
			}
		})
	}
	if !Supports("utilization", amdDeviceMetrics) || Supports("exclusive", amdDeviceMetrics) || Supports("throughput", amdDeviceMetrics) {
		t.Fatal("AMD exporter may report device gauges only")
	}
}

func TestJVM(t *testing.T) {
	for _, tc := range []struct {
		name, state string
		change      func(*Scope, []Series) []Series
	}{
		{"nonheap only", "observed", func(_ *Scope, s []Series) []Series { return append(s[:4], s[5:]...) }},
		{"direct only", "observed", func(_ *Scope, s []Series) []Series { return append(s[:3], s[4:]...) }},
		{"native measurements missing", "held", func(_ *Scope, s []Series) []Series { return append(s[:3], s[5:]...) }},
		{"page-rounded cgroup limit", "observed", func(tg *Scope, s []Series) []Series {
			tg.MemoryLimitBytes = 1e9
			s[7] = series("container_limit", 999997440, "")
			return s
		}},
		{"historical heap exceeded ceiling", "held", func(_ *Scope, s []Series) []Series { s[0].Values[2].Value = 300 << 20; return s }},
		{"historical commitment exceeded ceiling", "held", func(_ *Scope, s []Series) []Series { s[1].Values[2].Value = 300 << 20; return s }},
		{"healthy", "observed", func(_ *Scope, s []Series) []Series { return s }},
		{"pressure", "proposal", func(_ *Scope, _ []Series) []Series { return pressuredJVM() }},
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
			if f.State != tc.state || (f.TrialConfidence != nil) != (tc.state == "proposal") {
				t.Fatalf("%s: %s %v", f.State, f.Summary, f.Missing)
			}
			if tc.name == "nonheap only" || tc.name == "direct only" {
				missing := "direct_used"
				if tc.name == "direct only" {
					missing = "nonheap_used"
				}
				if !slices.Equal(f.Missing, []string{missing}) || !strings.Contains(f.Summary, "partial native memory evidence") || f.Proposed != 0 {
					t.Fatalf("unmeasured native memory: %+v", f)
				}
			}
			if f.State == "proposal" && f.Proposed != 288<<20 {
				t.Fatal(f.Proposed)
			}
		})
	}
}

func TestJVMAlignedMemoryContradictions(t *testing.T) {
	for _, tc := range []struct {
		name, reason string
		total, part  int
		dip          float64
		skew         bool
	}{
		{"steady pressure", "", 1, 0, 240 << 20, false},
		{"equal working set", "", 6, 8, 241 << 20, false},
		{"independent timing with disjoint ranges", "", 1, 0, 234 << 20, true},
		{"used above committed", "consistent heap and container memory measurements", 1, 0, 220 << 20, false},
		{"working set above usage", "consistent heap and container memory measurements", 6, 8, 235 << 20, false},
		{"unpaired low commitment", "time-aligned samples for overlapping memory measurements", 1, 0, 220 << 20, true},
		{"unpaired low usage", "time-aligned samples for overlapping memory measurements", 6, 8, 235 << 20, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := jvm()
			s[0] = series("heap_used", 232<<20, "")
			s[1] = series("heap_committed", 240<<20, "")
			s[2] = series("heap_max", 240<<20, "")
			s[5] = series("gc_fraction", 0.08, "")
			s[6] = series("container_used", 245<<20, "")
			s[8] = series("container_working_set", 241<<20, "")
			s[tc.total].Values[3].Value = tc.dip
			if tc.skew {
				s[tc.part].Values[3].Timestamp++
			}
			f := Analyze(target(), s)[0]
			if tc.reason == "" {
				if f.State != "proposal" || f.Proposed != 288<<20 {
					t.Fatalf("valid control: %s (%g), missing %v", f.State, f.Proposed, f.Missing)
				}
			} else if f.State != "held" || f.Proposed != 0 || !slices.Contains(f.Missing, tc.reason) {
				t.Fatalf("expected hold for %q: %s (%g), missing %v", tc.reason, f.State, f.Proposed, f.Missing)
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

func TestGPUAllocationBelongsToContainer(t *testing.T) {
	valid := gpu()
	tagged := valid[0]
	tagged.Device = "GPU-a"
	for _, tc := range []struct {
		name  string
		input []Series
	}{
		{"extra tagged stream first", append([]Series{tagged}, valid...)},
		{"extra tagged stream last", append(slices.Clone(valid), tagged)},
		{"only tagged allocation", append([]Series{tagged}, valid[1:]...)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := Analyze(target(), tc.input)[0]
			if f.State != "held" || f.Proposed != 0 || f.ResourceHours != nil || !slices.Contains(f.Missing, "one valid container-level GPU allocation per Pod") {
				t.Fatalf("ambiguous allocation: state=%s proposed=%g hours=%v missing=%v", f.State, f.Proposed, f.ResourceHours, f.Missing)
			}
			for _, r := range f.Readings {
				if r.Signal == "allocation" && r.Device != "" {
					t.Fatal("device-labeled allocation retained", r)
				}
			}
		})
	}
	// Invalid source and device labels still describe an ambiguous allocation in this scope.
	foreignSource := valid[0]
	foreignSource.Source = "dcgm"
	f := Analyze(target(), append(slices.Clone(valid), foreignSource))[0]
	if f.State != "held" || f.ResourceHours != nil || !slices.Contains(f.Missing, "one valid container-level GPU allocation per Pod") {
		t.Fatalf("malformed allocation exposed measured hours: %+v", f)
	}

	untaggedDevice := valid[1]
	untaggedDevice.Device = ""
	f = Analyze(target(), append(slices.Clone(valid), tagged, untaggedDevice))[0]
	if !slices.Contains(f.Missing, "one valid container-level GPU allocation per Pod") || !slices.Contains(f.Missing, "valid, uniquely attributed input streams") {
		t.Fatalf("independent attribution errors were hidden: %v", f.Missing)
	}

	tagged.Revision = "previous"
	f = Analyze(target(), append(slices.Clone(valid), tagged))[0]
	if f.State != "proposal" || f.Proposed != 1 || f.ResourceHours == nil || *f.ResourceHours != 0.5 {
		t.Fatalf("foreign allocation altered current evidence: %+v", f)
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

func TestJVMHeapLimitMismatch(t *testing.T) {
	// Sustained heap, GC and working-set pressure would otherwise qualify for a
	// limit trial. A configuration mismatch is a separate finding.
	input := jvm()
	input[0] = series("heap_used", 244<<20, "")
	input[1] = series("heap_committed", 245<<20, "")
	input[2] = series("heap_max", 264<<20, "")
	input[5] = series("gc_fraction", 0.1, "")
	input[6] = series("container_used", 255<<20, "")
	input[8] = series("container_working_set", 246<<20, "")
	f := Analyze(target(), input)[0]
	if f.State != "mismatch" || f.Proposed != 0 || !strings.Contains(f.Summary, "264 MiB") || !strings.Contains(f.Summary, "256 MiB") {
		t.Fatal(f)
	}

	// Both limits alone can establish this observation. Missing GC and native
	// memory stay visible and cannot turn the observation into a sizing trial.
	limits := []Series{series("heap_max", 512<<20, ""), series("container_limit", 256<<20, "")}
	f = Analyze(target(), limits)[0]
	if f.State != "mismatch" || f.Proposed != 0 || len(f.Missing) == 0 || !strings.Contains(f.Summary, "512 MiB") {
		t.Fatal(f)
	}
	for _, tc := range []struct {
		name   string
		change func(*Scope, []Series)
	}{
		{"unverified applied limit", func(s *Scope, _ []Series) { s.MemoryLimitBytes = 0 }},
		{"partial inventory", func(s *Scope, _ []Series) { s.Complete = false }},
		{"young JVM", func(s *Scope, _ []Series) { s.CurrentPods["p"] = at - 60000 }},
		{"changing ceiling", func(_ *Scope, s []Series) { s[0].Values[3].Value /= 2 }},
		{"stale ceiling", func(_ *Scope, s []Series) { s[0].Values = s[0].Values[:3] }},
		{"equal ceilings", func(_ *Scope, s []Series) { s[0] = series("heap_max", 256<<20, "") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			scope := target()
			input := []Series{series("heap_max", 512<<20, ""), series("container_limit", 256<<20, "")}
			tc.change(&scope, input)
			f := Analyze(scope, input)[0]
			if f.State != "held" || f.Proposed != 0 {
				t.Fatal(f)
			}
		})
	}
}

func TestJVMPartialMismatchEvidence(t *testing.T) {
	s := target()
	s.MemoryLimitBytes = 500_000_000
	limits := []Series{series("heap_max", 512<<20, ""), series("container_limit", 499_998_720, "")}
	f := Analyze(s, limits)[0]
	if f.State != "mismatch" || !strings.Contains(f.Summary, "476.84 MiB") {
		t.Fatal(f)
	}
	limits[0] = series("heap_max", 500_000_000, "")
	f = Analyze(s, limits)[0]
	if !strings.Contains(f.Summary, "500000000 bytes") || !strings.Contains(f.Summary, "499998720 bytes") {
		t.Fatal(f)
	}
	f = Analyze(s, append(limits, series("container_used", 512<<20, "")))[0]
	if f.State != "held" || f.Proposed != 0 {
		t.Fatal(f)
	}
}

func TestJVMNativeOnlyBackoff(t *testing.T) {
	scope := target()
	scope.Complete = false
	scope.CurrentPods["p"] = 0
	marker := series("jvm_expected", 1, "")
	backoff := series("jvm_restart_backoff", 3, "")
	if findings := Analyze(scope, []Series{backoff}); len(findings) != 0 {
		t.Fatal(findings)
	}
	f := Analyze(scope, []Series{marker, backoff})[0]
	if f.State != "held" || f.Proposed != 0 || !strings.Contains(f.Summary, "restart count 3") {
		t.Fatal(f)
	}
	f = Analyze(scope, []Series{marker, backoff, marker})[0]
	if strings.Contains(f.Summary, "backing off") || f.Proposed != 0 {
		t.Fatal(f)
	}
}

func TestJVMRestartBackoff(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*Scope, []Series) []Series
		want   bool
	}{
		{"current native status", func(_ *Scope, s []Series) []Series { return s }, true},
		{"cleared by newer inventory", func(_ *Scope, s []Series) []Series { s[1].Values[0].Timestamp--; return s }, false},
		{"prior container lifetime", func(scope *Scope, s []Series) []Series {
			scope.CurrentPods["p"] = at
			s[0].Values[0].Timestamp--
			s[1].Values[0].Timestamp--
			return s
		}, false},
		{"stale native pair", func(_ *Scope, s []Series) []Series {
			for i := range s {
				s[i].Values[0].Timestamp -= 120000
			}
			return s
		}, false},
		{"different release", func(_ *Scope, s []Series) []Series { s[1].Revision = "old"; return s }, false},
		{"unmarked container", func(_ *Scope, s []Series) []Series { return s[1:] }, false},
		{"unverified workload", func(_ *Scope, s []Series) []Series { s[1].WorkloadUID = ""; return s }, false},
		{"exporter supplied count", func(_ *Scope, s []Series) []Series { s[1].Source = "jvm-exporter"; return s }, false},
		{"fractional count", func(_ *Scope, s []Series) []Series { s[1].Values[0].Value = 2.5; return s }, false},
		{"ambiguous backoff", func(_ *Scope, s []Series) []Series { return append(s, s[1]) }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			scope := target()
			scope.Complete = false
			scope.CurrentPods["p"] = 0 // The waiting container has no running start time.
			input := []Series{series("jvm_expected", 1, ""), series("jvm_restart_backoff", 3, "")}
			for i := range input {
				input[i].Values = input[i].Values[len(input[i].Values)-1:]
			}
			input = tc.change(&scope, input)
			input = append(input, series("heap_max", 128<<20, ""))
			f := Analyze(scope, input)[0]
			var found bool
			for _, r := range f.Readings {
				if r.Signal == "heap_max" && scope.CurrentPods["p"] == 0 {
					t.Fatal("previous lifetime exposed", r)
				}
				if r.Signal == "jvm_restart_backoff" {
					found = true
					if r.Last != 3 || r.Samples != 1 || r.Origin != "measured" || r.Source != "kubernetes" {
						t.Fatal(r)
					}
				}
			}
			if found != tc.want || strings.Contains(f.Summary, "backing off") != tc.want || f.State != "held" || f.Proposed != 0 {
				t.Fatalf("want backoff %v: got %s, %+v", tc.want, f.Summary, f.Readings)
			}
		})
	}
}

func TestJVMBackoffCountsBelongToIndividualPods(t *testing.T) {
	scope := target()
	scope.CurrentPods = map[string]int64{"p": 0, "q": 0}
	var input []Series
	for pod, count := range map[string]float64{"p": 3, "q": 9} {
		marker := series("jvm_expected", 1, "")
		marker.PodUID = pod
		backoff := series("jvm_restart_backoff", count, "")
		backoff.PodUID = pod
		input = append(input, marker, backoff)
	}
	f := Analyze(scope, input)[0]
	if f.State != "held" || f.Proposed != 0 || !strings.Contains(f.Summary, "on 2 Pods") {
		t.Fatal(f)
	}
	counts := map[string]float64{}
	for _, r := range f.Readings {
		if r.Signal == "jvm_restart_backoff" {
			counts[r.PodUID] = r.Last
		}
	}
	if len(counts) != 2 || counts["p"] != 3 || counts["q"] != 9 {
		t.Fatal(counts)
	}
}

func TestScopedInventoryHolds(t *testing.T) {
	input := append(gpu(), jvm()...)
	for _, tc := range []struct {
		name, gpuState, jvmState string
		gpuConflict, restarting  bool
	}{
		{"GPU inventory mismatch", "held", "observed", true, false},
		{"same container restarting", "held", "held", false, true},
		{"both", "held", "held", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			scope := target()
			scope.GPUAllocationConflict, scope.JVMRestarting = tc.gpuConflict, tc.restarting
			f := Analyze(scope, input)
			if len(f) != 2 || f[0].State != tc.gpuState || f[1].State != tc.jvmState || (f[0].ResourceHours == nil) != tc.gpuConflict {
				t.Fatalf("scoped holds: %+v", f)
			}
			if slices.Contains(f[1].Missing, "fresh, complete revision inventory") || slices.Contains(f[1].Missing, "running JVM container lifetime") != tc.restarting {
				t.Fatalf("unexpected JVM hold reasons: %v", f[1].Missing)
			}
		})
	}
	scope := target()
	scope.GPUAllocationConflict = true
	f := Analyze(scope, nil)
	if len(f) != 1 || f[0].Resource != "gpu" || f[0].State != "held" || f[0].ResourceHours != nil {
		t.Fatal(f)
	}
}

func TestAcceptedSampleTimes(t *testing.T) {
	input := []Series{series("heap_used", 50, "")}
	input[0].Values = append([]analysis.Sample{{Timestamp: at - Window.Milliseconds() - 1, Value: 50}}, input[0].Values...)
	duplicate := input[0]
	duplicate.Values = slices.Clone(input[0].Values)
	for i := range duplicate.Values {
		duplicate.Values[i].Timestamp--
	}
	input = append(input, duplicate)
	withTimes := AnalyzeWithSampleTimes(target(), input)[0]
	if len(withTimes.Readings) != 1 || withTimes.State != "held" {
		t.Fatal(withTimes)
	}
	r := withTimes.Readings[0]
	if len(r.SampleTimes) != r.Samples || len(r.SampleTimes) != 16 {
		t.Fatal(r.SampleTimes)
	}
	for i, ts := range r.SampleTimes {
		if ts != input[0].Values[i+1].Timestamp {
			t.Fatalf("timestamp %d: %d", i, ts)
		}
	}
	if Analyze(target(), input)[0].Readings[0].SampleTimes != nil {
		t.Fatal("unrequested timestamps retained")
	}
}

func TestContainerSignalsRejectDeviceLabels(t *testing.T) {
	for _, signal := range []string{"throughput", "queue", "single_device_capacity", "representative_peak", "heap_used"} {
		input := gpu()
		if ResourceForSignal(signal) == "jvm" {
			input = jvm()
		}
		extra := series(signal, 1, "GPU-extra")
		f := Analyze(target(), append(input, extra))[0]
		if f.State != "held" || !slices.Contains(f.Missing, "valid, uniquely attributed input streams") {
			t.Fatalf("%s: %+v", signal, f)
		}
	}
}

func TestWholeGPUHoursAcrossMixedWorkers(t *testing.T) {
	scope := target()
	scope.CurrentPods["q"] = scope.CurrentPods["p"]
	for _, mixedPod := range []string{"p", "q"} {
		a, b := series("allocation", 1, ""), series("allocation", 1, "")
		b.PodUID = "q"
		if mixedPod == "p" {
			a.Profile = "nvidia.com/mig-1g.5gb"
		} else {
			b.Profile = "nvidia.com/mig-1g.5gb"
		}
		f := Analyze(scope, []Series{a, b})[0]
		if f.ResourceHours != nil || f.Proposed != 0 {
			t.Fatal(f)
		}
	}
}

func TestExclusiveBoundary(t *testing.T) {
	input := gpu()
	for i := range input {
		if input[i].Signal != "exclusive" {
			continue
		}
		before := analysis.Sample{Timestamp: at - Window.Milliseconds() - 1000, Value: 0}
		input[i].Values = append([]analysis.Sample{before}, input[i].Values[1:]...)
	}
	f := Analyze(target(), input)[0]
	if f.State != "held" || !slices.Contains(f.Missing, "recent 15-minute coverage for exclusive") {
		t.Fatal(f)
	}
}

func TestOwnershipChangeExactlyAtWindowStart(t *testing.T) {
	input := gpu()
	for i := range input {
		if input[i].Signal == "allocation" || input[i].Signal == "exclusive" {
			earlier := analysis.Sample{Timestamp: at - Window.Milliseconds() - 1000, Value: 0}
			input[i].Values = append([]analysis.Sample{earlier}, input[i].Values...)
		}
	}
	f := Analyze(target(), input)[0]
	if f.State != "proposal" || f.ResourceHours == nil || *f.ResourceHours != .5 {
		t.Fatal(f)
	}
}

func TestPartialMismatchRejectsImpossibleGauges(t *testing.T) {
	limits := []Series{series("heap_max", 512<<20, ""), series("container_limit", 256<<20, "")}
	if f := Analyze(target(), append(limits, series("heap_used", 100<<20, "")))[0]; f.State != "mismatch" {
		t.Fatal(f)
	}
	for _, s := range []Series{series("heap_used", 600<<20, ""), series("container_working_set", 300<<20, "")} {
		input := []Series{series("heap_max", 512<<20, ""), series("container_limit", 256<<20, ""), s}
		if f := Analyze(target(), input)[0]; f.State != "held" || f.Proposed != 0 {
			t.Fatal(f)
		}
	}
}

func TestRuntimeEvidenceBoundary(t *testing.T) {
	previous := target()
	boundary := at - (5 * time.Minute).Milliseconds()
	for _, id := range []analysis.CurrentIdentity{
		{ReleaseStartedAt: boundary, RolloutBoundaryVerified: true, ReleaseStartInferred: true},
		{UsageStart: boundary},
	} {
		id.Available, id.WorkloadUID, id.Release, id.Timestamp = true, previous.Target.WorkloadUID, previous.Target.Release, at
		inventory := analysis.Inventory{Available: true, Eligible: 1, CurrentPods: previous.CurrentPods, Timestamp: at}
		scope := CurrentScope(previous.Target, id, inventory, analysis.Signal{}, at)
		f := Analyze(scope, gpu())[0]
		if !scope.Complete || f.State != "held" || f.ResourceHours == nil || math.Abs(*f.ResourceHours-2*5.0/60) > 1e-8 {
			t.Fatalf("allocation crossed verified boundary: %+v", f)
		}
		for _, r := range f.Readings {
			if r.FirstAt < boundary {
				t.Fatalf("pre-boundary evidence: %+v", r)
			}
		}
		scope.CurrentPods = map[string]int64{"p": 0}
		for _, f := range Analyze(scope, gpu()) {
			if f.ResourceHours != nil || f.Proposed > 0 {
				t.Fatal("boundary substituted for unknown container start")
			}
		}
	}
}

func TestGPUBackoffFollowsCurrentContainerStatus(t *testing.T) {
	marker := series("jvm_expected", 1, "")
	backoff := series("jvm_restart_backoff", 3, "")
	f := Analyze(target(), append(gpu(), marker, backoff))[0]
	if f.State != "held" || f.ResourceHours == nil || *f.ResourceHours != 0.5 || !slices.Contains(f.Missing, "running container lifetime for GPU sizing") {
		t.Fatal(f)
	}
	backoff.Values[len(backoff.Values)-1].Timestamp--
	f = Analyze(target(), append(gpu(), marker, backoff))[0]
	if f.State != "proposal" {
		t.Fatal(f)
	}
}

func TestTrialConfidenceUsesLeastCoveredRequiredStream(t *testing.T) {
	for _, tc := range []struct {
		name, signal, device string
		input                func() []Series
	}{
		{"NVIDIA historical demand", "representative_peak", "", gpu},
		{"NVIDIA one-device trial", "single_device_capacity", "", t4Canary},
		{"NVIDIA unused sibling memory", "framebuffer_used", "GPU-b", gpu},
		{"JVM pressure", "gc_fraction", "", pressuredJVM},
		{"JVM container pressure", "container_working_set", "", pressuredJVM},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := tc.input()
			if tc.signal == "gc_fraction" {
				// A current JVM marker describes presence. Its duration is irrelevant.
				marker := series("jvm_expected", 1, "")
				marker.Values = marker.Values[len(marker.Values)-1:]
				input = append(input, marker)
			}
			full := Analyze(target(), input)[0]
			wantTie := "allocation"
			if full.Resource == "jvm" {
				wantTie = "heap_max"
			}
			if full.TrialConfidence == nil || full.TrialConfidence.Score != 95 || full.TrialConfidence.Coverage != 1 || full.TrialConfidence.LimitingSignal != wantTie {
				t.Fatalf("complete trial: %+v", full.TrialConfidence)
			}
			for i := range input {
				stream := &input[i]
				if stream.Signal == tc.signal && stream.Device == tc.device {
					stream.Values = stream.Values[1:]
				}
			}
			trial := Analyze(target(), input)[0].TrialConfidence
			if trial == nil || trial.Score != 88 || trial.Coverage != 14.0/15 || trial.LimitingSignal != tc.signal || trial.LimitingDevice != tc.device {
				t.Fatalf("14-minute trial: %+v", trial)
			}
			slices.Reverse(input)
			reverse := AnalyzeWithSampleTimes(target(), input)[0].TrialConfidence
			if reverse == nil || *reverse != *trial {
				t.Fatalf("reader/order changed confidence: %+v to %+v", trial, reverse)
			}
		})
	}
}

func TestTrialConfidenceRejectsInterruptedStream(t *testing.T) {
	input := gpu()
	// Removing one interior point still leaves matching start and end times.
	// The two-minute interval exceeds the continuity limit.
	input[9].Values = slices.Delete(input[9].Values, 7, 8)
	f := Analyze(target(), input)[0]
	if f.State != "held" || f.TrialConfidence != nil || !slices.Contains(f.Missing, "recent 15-minute coverage for single_device_capacity") {
		t.Fatalf("interrupted trial evidence: %+v", f.TrialConfidence)
	}
}

func TestClippedActiveToIdleDeviceHoldsTrial(t *testing.T) {
	for _, signal := range []string{"utilization", "framebuffer_used"} {
		input := gpu()
		cutoff := at - Window.Milliseconds()
		for i := range input {
			stream := &input[i]
			if stream.Signal != signal || stream.Device != "GPU-b" {
				continue
			}
			stream.Values = []analysis.Sample{{Timestamp: cutoff - 1000, Value: 1}}
			for offset := int64(60_000); offset <= 810_000; offset += 75_000 {
				stream.Values = append(stream.Values, analysis.Sample{Timestamp: cutoff + offset})
			}
		}
		f := Analyze(target(), input)[0]
		if f.State != "held" || f.TrialConfidence != nil || !strings.Contains(f.Summary, "idle") {
			t.Errorf("%s crossed from active before the window to zero after the boundary: %s (%v)", signal, f.State, f.Missing)
		}
	}
}

func TestLookbackOnlyStreamsAreNotCurrentEvidence(t *testing.T) {
	for _, fence := range []int64{0, at - 30_000} {
		scope := target()
		scope.EvidenceStart = fence
		first := max(at-Window.Milliseconds(), fence)
		stale := append(gpu(), jvm()...)
		stale = append(stale, series("jvm_expected", 1, ""), series("jvm_restart_backoff", 2, ""))
		for i := range stale {
			stale[i].Values = []analysis.Sample{{Timestamp: first - 1000, Value: stale[i].Values[0].Value}}
		}
		if findings := Analyze(scope, stale); len(findings) != 0 {
			t.Errorf("before %d: generated %d empty runtime findings", first, len(findings))
		}
		fresh := gpu()
		findings := Analyze(scope, append(stale, fresh...))
		if len(findings) != 1 || findings[0].Resource != "gpu" || len(findings[0].Readings) != len(fresh) ||
			slices.Contains(findings[0].Missing, "one valid container-level GPU allocation per Pod") {
			t.Errorf("lookback-only siblings displaced current streams at %d", first)
		}
	}
}
