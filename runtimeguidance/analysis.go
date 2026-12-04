// Copyright Kedify Inc.
// SPDX-License-Identifier: LicenseRef-Kedify-Commercial-1.0 AND LicenseRef-Kedify-Public-Source-1.0

// Package runtimeguidance evaluates bounded exporter observations without I/O.
package runtimeguidance

import (
	"math"
	"slices"
	"strings"
	"time"

	"github.com/kedify/recommender/analysis"
)

// DedicatedGPUInventory identifies a native Pod inventory checked for mixed, shared and claim-based resources.
const DedicatedGPUInventory = "dedicated-v1"

const (
	Metric           = "kedify_insights_runtime_sample"
	Version          = "runtime-guidance/v3"
	Window           = 15 * time.Minute
	maxGap           = 90 * time.Second
	QueryWindow      = Window + maxGap
	maxSeriesSamples = 2048
)

// Scope describes current Kubernetes inventory in one cluster. A Pod running
// since zero has an unknown container lifetime and cannot authorize a change.
type Scope struct {
	Target           analysis.Target
	CurrentPods      map[string]int64
	Complete         bool
	MemoryLimitBytes float64
	At               int64
	// EvidenceStart fences observations preceding a verified rollout or inventory recovery.
	EvidenceStart int64
	// Device evidence disagrees with native GPU inventory for this container.
	GPUAllocationConflict bool
	// The observed JVM container is between running lifetimes.
	JVMRestarting bool
}

// Series carries source samples, never interpolated or extended to query time.
// Namespace and container are supplied by the scrape configuration. PodUID is
// the application Pod UID, including on an exporter running outside that Pod.
type Series struct {
	Namespace, Container, PodUID, WorkloadUID, Revision string
	Source, Signal, Device, Profile, GPUInventory       string
	Values                                              []analysis.Sample
}

// Reading describes one input stream in the selected container lifetime.
// Coverage is time between consecutive samples no more than 90 seconds apart.
type UtilizationDistribution struct {
	Median      float64 `json:"median"`
	P95         float64 `json:"p95"`
	IdleSamples int     `json:"idleSamples"`
}

type Reading struct {
	// A clipped interval from a nonzero device reading to zero cannot establish idleness.
	NonzeroBeforeWindow bool                     `json:"nonzeroBeforeWindow,omitempty"`
	Gap                 bool                     `json:"interrupted,omitempty"`
	Utilization         *UtilizationDistribution `json:"utilization,omitempty"`
	Buckets             [15]*float64             `json:"buckets"` // Per-minute maxima, oldest first; nil for a gap.
	Signal              string                   `json:"signal"`
	Source              string                   `json:"source"`
	Origin              string                   `json:"origin"`
	PodUID              string                   `json:"podUID"`
	Device              string                   `json:"device,omitempty"`
	Profile             string                   `json:"profile,omitempty"`
	Unit                string                   `json:"unit"`
	Min                 float64                  `json:"min"`
	Max                 float64                  `json:"max"`
	Last                float64                  `json:"last"`
	FirstAt             int64                    `json:"firstAt"`
	LastAt              int64                    `json:"lastAt"`
	Coverage            float64                  `json:"coverage"`
	Samples             int                      `json:"samples"`
	// SampleTimes is populated on request for evidence accounting, in milliseconds.
	SampleTimes []int64 `json:"-"`
	// GPUInventory records the native allocation check that qualified a count trial.
	GPUInventory string `json:"gpuInventory,omitempty"`
}

// TrialConfidence measures coverage of the required inputs to a qualified canary.
type TrialConfidence struct {
	Score          int     `json:"score"`
	Coverage       float64 `json:"coverage"`
	LimitingSignal string  `json:"limitingSignal"`
	LimitingDevice string  `json:"limitingDevice,omitempty"`
}

type Finding struct {
	TrialConfidence *TrialConfidence `json:"trialConfidence,omitempty"`
	Resource        string           `json:"resource"`
	State           string           `json:"state"`
	Summary         string           `json:"summary"`
	Missing         []string         `json:"missing,omitempty"`
	Readings        []Reading        `json:"readings,omitempty"`
	Original        float64          `json:"original,omitempty"`
	Proposed        float64          `json:"proposed,omitempty"`
	Unit            string           `json:"unit,omitempty"`
	ResourceHours   *float64         `json:"resourceHours,omitempty"`
	At              int64            `json:"at"`
}
type definition struct{ resource, source, origin, unit string }

var fields = map[string]definition{
	"exclusive":              {"gpu", "device-inventory", "configured", "dedicated"},
	"jvm_expected":           {"jvm", "kubernetes", "configured", "container"},
	"jvm_restart_backoff":    {"jvm", "kubernetes", "measured", "restarts"},
	"allocation":             {"gpu", "kubernetes", "configured", "devices"},
	"utilization":            {"gpu", "dcgm", "measured", "%"},
	"framebuffer_used":       {"gpu", "dcgm", "measured", "MiB"},
	"framebuffer_total":      {"gpu", "dcgm", "measured", "MiB"},
	"queue":                  {"gpu", "serving", "measured", "requests"},
	"throughput":             {"gpu", "serving", "derived", "requests/s"},
	"single_device_capacity": {"gpu", "verified-canary", "measured", "requests/s"},
	"heap_used":              {"jvm", "jvm-exporter", "measured", "bytes"},
	"heap_committed":         {"jvm", "jvm-exporter", "measured", "bytes"},
	"heap_max":               {"jvm", "jvm-exporter", "measured", "bytes"},
	"nonheap_used":           {"jvm", "jvm-exporter", "measured", "bytes"},
	"direct_used":            {"jvm", "jvm-exporter", "measured", "bytes"},
	"gc_fraction":            {"jvm", "jvm-exporter", "derived", "ratio"},
	"container_working_set":  {"jvm", "cgroup", "derived", "bytes"},
	"representative_peak":    {"gpu", "verified-history", "measured", "requests/s"},
	"container_used":         {"jvm", "cgroup", "measured", "bytes"},
	"container_limit":        {"jvm", "cgroup", "configured", "bytes"},
}

// FromLabels accepts only fixed identity fields from a Prometheus series.
func FromLabels(get func(string) string) Series {
	return Series{
		Namespace: get("namespace"), Container: get("container"), PodUID: get("podUID"),
		WorkloadUID: get("workloadUID"), Revision: get("workloadRevision"),
		Signal: get("signal"), Source: get("source"), Device: get("deviceUUID"),
		Profile: get("profile"), GPUInventory: get("gpuInventory"),
	}
}

// ResourceForSignal returns "gpu" or "jvm" for a known signal, or "" otherwise.
func ResourceForSignal(signal string) string { return fields[signal].resource }

func Supports(signal, source string) bool {
	d, ok := fields[signal]
	return ok && (source == d.source || (source == amdDeviceMetrics && d.source == "dcgm"))
}

// LatestWindowSample returns the last ordered source sample inside this container
// lifetime, recovery fence and evaluation window. Earlier points may only help
// clip a continuous interval for a stream that also has current evidence.
func (scope Scope) LatestWindowSample(values []analysis.Sample, containerStart int64) (analysis.Sample, bool) {
	cutoff := max(containerStart, scope.EvidenceStart, scope.At-Window.Milliseconds())
	if len(values) <= maxSeriesSamples {
		for i := len(values) - 1; i >= 0; i-- {
			p := values[i]
			if p.Timestamp >= cutoff && p.Timestamp <= scope.At {
				return p, true
			}
		}
	}
	return analysis.Sample{}, false
}

// Analyze returns at most one finding per runtime. Sizing and generic OOM
// findings run independently. Duplicate series and partial inventories hold.
func Analyze(scope Scope, input []Series) []Finding {
	return analyze(scope, input, false)
}

// AnalyzeWithSampleTimes also includes the exact retained observation timestamps
// on each reading. Rejected streams and values outside the window contribute none.
func AnalyzeWithSampleTimes(scope Scope, input []Series) []Finding {
	return analyze(scope, input, true)
}

func analyze(scope Scope, input []Series, keepTimes bool) []Finding {
	t := scope.Target
	if t.WorkloadUID == "" || t.Release == "" || t.Container == "" || scope.At <= 0 {
		return nil
	}
	groups := map[string][]Reading{}
	if scope.GPUAllocationConflict {
		groups["gpu"] = nil
	}
	invalid := map[string]bool{}
	hours := 0.0
	allocated := false
	allocationAmbiguous := false
	reject := func(group, signal string) {
		if signal == "allocation" {
			allocationAmbiguous = true
		} else {
			invalid[group] = true
		}
	}
	seen := map[[3]string]bool{}
	jvmMarkerTimes := map[string]int64{}
	ambiguousJVMStatus := map[string]bool{}
	// Only a single current JVM can authorize a settings change. Keep references
	// to its validated gauges to check exact-time contradictions before sizing.
	jvmMemory := map[string][]analysis.Sample{}
	for _, s := range input {
		def, ok := fields[s.Signal]
		start, owned := scope.CurrentPods[s.PodUID]
		if !ok || !owned || s.PodUID == "" || s.Namespace != t.Namespace || s.Container != t.Container || (s.WorkloadUID != "" && s.WorkloadUID != t.WorkloadUID) || (s.Revision != "" && s.Revision != t.Release) {
			continue
		}
		// Native JVM status describes the named Pod/container even between runs.
		// Exporter values still require a known running-container lifetime.
		nativeStatus := s.Source == "kubernetes" && (s.Signal == "jvm_expected" || s.Signal == "jvm_restart_backoff") &&
			s.WorkloadUID == t.WorkloadUID && s.Revision == t.Release && s.Device == "" && s.Profile == ""
		if nativeStatus && start <= 0 {
			start = max(int64(1), scope.At-maxGap.Milliseconds())
		}
		// Silence cannot introduce a finding, a duplicate or an invalid source.
		// Over-budget streams still take the conservative rejection path below.
		if len(s.Values) <= maxSeriesSamples {
			if _, current := scope.LatestWindowSample(s.Values, start); !current {
				continue
			}
		}
		if s.Signal == "jvm_restart_backoff" {
			if !nativeStatus || len(s.Values) == 0 || len(s.Values) > maxSeriesSamples {
				continue
			}
			// This is the current backoff count, not a series of restart events.
			last := s.Values[len(s.Values)-1]
			if last.Timestamp < max(start, scope.At-maxGap.Milliseconds()) || last.Timestamp > scope.At || last.Value < 1 || last.Value > math.MaxInt32 || math.Trunc(last.Value) != last.Value {
				continue
			}
			s.Values = s.Values[len(s.Values)-1:]
		}
		group := def.resource
		if _, ok := groups[group]; !ok {
			groups[group] = nil
		}
		if (s.Signal == "single_device_capacity" || s.Signal == "representative_peak") && (s.WorkloadUID != t.WorkloadUID || s.Revision != t.Release || s.Profile == "") {
			reject(group, s.Signal)
			continue
		}
		deviceSignal := def.source == "dcgm" || s.Signal == "exclusive"
		if deviceSignal != (s.Device != "") || len(s.Device) > 96 {
			reject(group, s.Signal)
			continue
		}
		if !Supports(s.Signal, s.Source) || start <= 0 || len(s.Values) > maxSeriesSamples || len(groups[group]) >= 64 {
			reject(group, s.Signal)
			continue
		}
		key := [3]string{s.PodUID, s.Signal, s.Device}
		if seen[key] {
			if nativeStatus {
				ambiguousJVMStatus[s.PodUID] = true
			}
			reject(group, s.Signal)
			continue
		}
		seen[key] = true
		r, integral, ok := summarize(scope.At, max(start, scope.EvidenceStart), s, def, keepTimes)
		if !ok {
			reject(group, s.Signal)
			continue
		}
		if s.Signal == "allocation" {
			allocated = allocated || r.Coverage > 0
			hours += integral / float64(time.Hour.Milliseconds())
		}
		if len(scope.CurrentPods) == 1 && s.Device == "" {
			switch s.Signal {
			case "heap_used", "heap_committed", "container_working_set", "container_used":
				jvmMemory[s.Signal] = s.Values
			}
		}
		if nativeStatus && s.Signal == "jvm_expected" && r.Last == 1 {
			jvmMarkerTimes[s.PodUID] = r.LastAt
		}
		groups[group] = append(groups[group], r)
	}
	// Backoff and its JVM marker must come from the same inventory pass.
	// An old or ambiguous marker cannot block either resource after recovery.
	restarting := scope.JVMRestarting
	if rows, ok := groups["jvm"]; ok {
		rows = slices.DeleteFunc(rows, func(r Reading) bool {
			return r.Signal == "jvm_restart_backoff" && (ambiguousJVMStatus[r.PodUID] || jvmMarkerTimes[r.PodUID] != r.LastAt)
		})
		if len(rows) == 0 && !invalid["jvm"] {
			delete(groups, "jvm")
		} else {
			groups["jvm"] = rows
			restarting = restarting || slices.ContainsFunc(rows, func(r Reading) bool { return r.Signal == "jvm_restart_backoff" })
		}
	}
	var out []Finding
	for _, group := range []string{"gpu", "jvm"} {
		rows, ok := groups[group]
		if !ok {
			continue
		}
		slices.SortFunc(rows, func(a, b Reading) int {
			return strings.Compare(a.PodUID+"/"+a.Signal+"/"+a.Device, b.PodUID+"/"+b.Signal+"/"+b.Device)
		})
		f := Finding{Resource: group, State: "held", At: scope.At, Readings: rows}
		if !scope.Complete {
			f.Missing = append(f.Missing, "fresh, complete revision inventory")
		}
		if group == "jvm" && restarting {
			f.Missing = append(f.Missing, "running JVM container lifetime")
		}
		if group == "jvm" && len(scope.CurrentPods) != 1 {
			f.Missing = append(f.Missing, "one current worker for a numeric change")
		}
		if group == "gpu" && allocationAmbiguous {
			f.Missing = append(f.Missing, "one valid container-level GPU allocation per Pod")
		}
		if invalid[group] {
			f.Missing = append(f.Missing, "valid, uniquely attributed input streams")
		}
		if group == "jvm" {
			for _, start := range scope.CurrentPods {
				if start > 0 && scope.At-start < int64((Window+5*time.Minute)/time.Millisecond) {
					f.Missing = append(f.Missing, "steady-state window after JVM startup")
					break
				}
			}
		}
		if group == "gpu" {
			if scope.GPUAllocationConflict {
				f.Missing = append(f.Missing, "GPU allocation consistent with current Pod inventory")
			}
			if allocated && !allocationAmbiguous && !scope.GPUAllocationConflict {
				f.ResourceHours = &hours
			}
			if scope.GPUAllocationConflict {
				f.Summary = "Hold GPU sizing until the allocation matches the current Pod inventory"
			} else {
				evaluateGPU(&f, len(scope.CurrentPods), restarting)
			}
		} else {
			evaluateJVM(&f, scope.MemoryLimitBytes, jvmMemory)
		}
		out = append(out, f)
	}
	return out
}

func summarize(at, start int64, s Series, d definition, keepTimes bool) (Reading, float64, bool) {
	r := Reading{Signal: s.Signal, Source: s.Source, Origin: d.origin, Unit: d.unit, PodUID: s.PodUID, Device: s.Device, Profile: s.Profile}
	if s.Signal == "allocation" && s.Source == "kubernetes" && s.GPUInventory == DedicatedGPUInventory {
		r.GPUInventory = DedicatedGPUInventory
	}
	cutoff := max(start, at-Window.Milliseconds())
	covered := int64(0)
	integral := 0.0
	var utilization []float64
	idle := 0
	var previous analysis.Sample
	for _, p := range s.Values {
		if p.Timestamp < max(start, cutoff-maxGap.Milliseconds()) || p.Timestamp > at {
			continue
		}
		if math.IsNaN(p.Value) || math.IsInf(p.Value, 0) || p.Value < 0 || (s.Signal == "utilization" && p.Value > 100) || (s.Signal == "gc_fraction" && p.Value > 1) || (s.Signal == "allocation" && math.Trunc(p.Value) != p.Value) {
			return r, 0, false
		}
		if previous.Timestamp > 0 && p.Timestamp <= previous.Timestamp {
			return r, 0, false
		}
		if p.Timestamp < cutoff {
			previous = p
			continue
		}
		if previous.Timestamp > 0 {
			gap := p.Timestamp - previous.Timestamp
			if gap <= maxGap.Milliseconds() {
				span := p.Timestamp - max(cutoff, previous.Timestamp)
				covered += span
				integral += previous.Value * float64(span)
				if previous.Timestamp < cutoff && span > 0 && previous.Value > 0 && p.Value == 0 &&
					(s.Signal == "utilization" || s.Signal == "framebuffer_used") {
					r.NonzeroBeforeWindow = true
				}
				// Ownership and allocation must be stable across the covered interval.
				if (s.Signal == "allocation" || s.Signal == "exclusive") && previous.Timestamp < cutoff && span > 0 && previous.Value != p.Value {
					r.Gap = true
				}
			} else if previous.Timestamp >= cutoff {
				r.Gap = true
			}
		}
		previous = p
		if r.Samples == 0 {
			r.Min = p.Value
			r.Max = p.Value
			r.FirstAt = p.Timestamp
		}
		r.Min = min(r.Min, p.Value)
		r.Max = max(r.Max, p.Value)
		r.Last = p.Value
		r.LastAt = p.Timestamp
		bucket := min(14, int((p.Timestamp-(at-Window.Milliseconds()))/time.Minute.Milliseconds()))
		if v := r.Buckets[bucket]; v == nil || p.Value > *v {
			value := p.Value
			r.Buckets[bucket] = &value
		}
		r.Samples++
		if keepTimes {
			r.SampleTimes = append(r.SampleTimes, p.Timestamp)
		}
		if s.Signal == "utilization" {
			utilization = append(utilization, p.Value)
			if p.Value == 0 {
				idle++
			}
		}
	}
	if len(utilization) > 0 {
		slices.Sort(utilization)
		// Nearest-rank sample percentiles. Idle is a count of zero-valued samples.
		r.Utilization = &UtilizationDistribution{Median: utilization[(len(utilization)-1)/2], P95: utilization[(95*len(utilization)+99)/100-1], IdleSamples: idle}
	}
	r.Coverage = float64(covered) / float64(Window.Milliseconds())
	return r, integral, r.Samples > 0
}

// Record only streams used by the policy. Each gate uses the existing coverage,
// freshness and continuity checks even for findings that never become a trial.
type requiredReadings struct {
	finding *Finding
	weakest *Reading
}

func (inputs *requiredReadings) require(signal, device string) Reading {
	f := inputs.finding
	for i := range f.Readings {
		r := &f.Readings[i]
		if r.Signal != signal || r.Device != device {
			continue
		}
		if r.Coverage < 0.90 || f.At-r.LastAt > maxGap.Milliseconds() || r.Gap {
			f.Missing = append(f.Missing, "recent 15-minute coverage for "+signal)
		}
		if inputs.weakest == nil || r.Coverage < inputs.weakest.Coverage {
			inputs.weakest = r
		}
		return *r
	}
	f.Missing = append(f.Missing, signal)
	return Reading{}
}

// Qualified trials have passed every gate, including at least 90% coverage.
func (inputs *requiredReadings) trialConfidence() *TrialConfidence {
	r := inputs.weakest
	return &TrialConfidence{
		Score: int(math.Floor(95 * r.Coverage)), Coverage: r.Coverage,
		LimitingSignal: r.Signal, LimitingDevice: r.Device,
	}
}

// CurrentScope verifies that the analyzed inventory belongs to this evaluation.
// The memory signal is the effective Pod limit verified by the native adapter.
func CurrentScope(t analysis.Target, id analysis.CurrentIdentity, inv analysis.Inventory, limit analysis.Signal, at int64) Scope {
	fresh := func(ts int64) bool { return ts > 0 && ts <= at && at-ts <= maxGap.Milliseconds() }
	s := Scope{Target: t, CurrentPods: inv.CurrentPods, At: at, EvidenceStart: id.UsageStart}
	if id.RolloutBoundaryVerified || !id.ReleaseStartInferred {
		s.EvidenceStart = max(s.EvidenceStart, id.ReleaseStartedAt)
	}
	s.Complete = id.Available && !id.Ambiguous && id.WorkloadUID == t.WorkloadUID && id.Release == t.Release && fresh(id.Timestamp) && inv.Available && fresh(inv.Timestamp) && inv.Excluded == 0 && inv.Eligible == len(inv.CurrentPods)
	if limit.Available && !limit.Unset && fresh(limit.Timestamp) {
		s.MemoryLimitBytes = limit.Value
	}
	return s
}
