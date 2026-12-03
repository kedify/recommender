// Copyright Kedify Inc.
// SPDX-License-Identifier: LicenseRef-Kedify-Commercial-1.0 AND LicenseRef-Kedify-Public-Source-1.0
package runtimeguidance

import (
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"

	"github.com/kedify/recommender/analysis"
)

// Compare only the part of each validated series summarized by this reading.
func readingWindow(r Reading, samples []analysis.Sample) []analysis.Sample {
	for len(samples) > 0 && samples[0].Timestamp < r.FirstAt {
		samples = samples[1:]
	}
	for len(samples) > 0 && samples[len(samples)-1].Timestamp > r.LastAt {
		samples = samples[:len(samples)-1]
	}
	return samples
}

// A part cannot exceed its total. Disjoint ranges prove consistency across
// independent scrape times. With overlapping ranges, a value that could exceed
// its counterpart needs a matching timestamp before it can support sizing.
func compareMemory(part, total Reading, gauges map[string][]analysis.Sample) (contradiction, unpaired bool) {
	if part.Samples == 0 || total.Samples == 0 || part.Max <= total.Min {
		return false, false
	}
	p := readingWindow(part, gauges[part.Signal])
	t := readingWindow(total, gauges[total.Signal])
	for len(p) > 0 || len(t) > 0 {
		switch {
		case len(t) == 0 || (len(p) > 0 && p[0].Timestamp < t[0].Timestamp):
			unpaired = unpaired || p[0].Value > total.Min
			p = p[1:]
		case len(p) == 0 || t[0].Timestamp < p[0].Timestamp:
			unpaired = unpaired || t[0].Value < part.Max
			t = t[1:]
		default:
			if p[0].Value > t[0].Value {
				return true, unpaired
			}
			p, t = p[1:], t[1:]
		}
	}
	return false, unpaired
}

func evaluateJVM(f *Finding, specLimit float64, gauges map[string][]analysis.Sample) {
	inputs := requiredReadings{finding: f}
	ceiling := inputs.require("heap_max", "")
	limit := inputs.require("container_limit", "")
	limitsVerified := ceiling.Min > 0 && ceiling.Min == ceiling.Max && limit.Min > 0 && limit.Min == limit.Max &&
		(limit.Last == specLimit || limit.Last == math.Floor(specLimit/4096)*4096)
	mismatch := len(f.Missing) == 0 && limitsVerified && ceiling.Last > limit.Last
	used := inputs.require("heap_used", "")
	committed := inputs.require("heap_committed", "")
	native, direct := Reading{}, Reading{}
	for _, r := range f.Readings {
		switch r.Signal {
		case "nonheap_used":
			native = inputs.require(r.Signal, "")
		case "direct_used":
			direct = inputs.require(r.Signal, "")
		}
	}
	if native.Samples == 0 && direct.Samples == 0 {
		f.Missing = append(f.Missing, "non-heap or direct memory")
	}
	gc := inputs.require("gc_fraction", "")
	resident := inputs.require("container_used", "")
	var working Reading
	for _, r := range f.Readings {
		if r.Signal == "container_working_set" {
			working = inputs.require(r.Signal, "")
			break
		}
	}
	f.Summary = "Hold JVM changes until runtime and container measurements cover steady state"
	var backoffPods, restarts int
	for _, r := range f.Readings {
		if r.Signal == "jvm_restart_backoff" {
			backoffPods++
			restarts = int(r.Last)
		}
	}
	if backoffPods > 0 {
		f.Summary = fmt.Sprintf("Kubernetes is backing off JVM container restarts on %d Pods. The JVM cause is unknown", backoffPods)
		if backoffPods == 1 {
			f.Summary = fmt.Sprintf("Kubernetes is backing off JVM container restarts on one Pod (restart count %d). The JVM cause is unknown", restarts)
		}
		return
	}
	heapConflict, heapUnpaired := compareMemory(used, committed, gauges)
	workingConflict, workingUnpaired := compareMemory(working, resident, gauges)
	if heapConflict || workingConflict {
		f.Missing = append(f.Missing, "consistent heap and container memory measurements")
		return
	}
	invalidMemory := (used.Samples > 0 && committed.Samples > 0 && (used.Last > committed.Last || used.Max > committed.Max)) ||
		(ceiling.Samples > 0 && (used.Max > ceiling.Min || committed.Max > ceiling.Min)) ||
		(limit.Samples > 0 && (resident.Max > limit.Max || working.Max > limit.Max)) ||
		(resident.Samples > 0 && working.Max > resident.Max)
	if mismatch && !invalidMemory {
		f.State = "mismatch"
		heapMiB := math.Round(ceiling.Last/(1<<20)*100) / 100
		limitMiB := math.Round(limit.Last/(1<<20)*100) / 100
		if heapMiB == limitMiB {
			f.Summary = fmt.Sprintf("The effective heap maximum of %.0f bytes exceeds the container limit of %.0f bytes", ceiling.Last, limit.Last)
		} else {
			f.Summary = fmt.Sprintf("The effective heap maximum of %s MiB exceeds the container limit of %s MiB",
				strconv.FormatFloat(heapMiB, 'f', -1, 64), strconv.FormatFloat(limitMiB, 'f', -1, 64))
		}
		return
	}
	if len(f.Missing) > 0 {
		return
	}
	if !limitsVerified || invalidMemory {
		f.Missing = []string{"consistent effective heap and container limits"}
		return
	}
	// These are independently sampled lower bounds on persistent pressure.
	// Do not infer native memory by subtracting committed heap from RSS.
	const heapPressure = 0.85
	if working.Samples > 0 && working.Min >= 0.9*limit.Last && ceiling.Last+native.Min+direct.Min >= limit.Last && used.Min >= heapPressure*ceiling.Last && gc.Min >= 0.05 {
		if heapUnpaired || workingUnpaired {
			f.Missing = append(f.Missing, "time-aligned samples for overlapping memory measurements")
			return
		}
		if limit.Last < 8*(1<<20) {
			return
		}
		f.State = "proposal"
		f.TrialConfidence = inputs.trialConfidence()
		f.Original = limit.Last
		f.Proposed = math.Floor(limit.Last*1.125/(1<<20)) * (1 << 20)
		f.Unit = "bytes"
		f.Summary = "Canary up to 12.5% more container memory while heap, GC and container pressure persist"
		return
	}
	if used.Min >= heapPressure*ceiling.Last && gc.Min >= 0.05 {
		f.State = "pressure"
		f.Summary = "Heap remains near its maximum during sustained GC"
		return
	}
	if ceiling.Last+native.Max+direct.Max >= limit.Last || working.Max >= 0.9*limit.Last {
		f.State = "pressure"
		f.Summary = "Little container headroom for heap and native memory"
		return
	}
	if working.Samples == 0 && resident.Max >= 0.9*limit.Last {
		f.Missing = append(f.Missing, "container working set excluding inactive file cache")
		f.Summary = "Container usage includes cache; hold memory sizing until the working set is known"
		return
	}
	f.State = "observed"
	f.Summary = "Keep current settings; observed heap and container memory have headroom"
	if native.Samples == 0 || direct.Samples == 0 {
		f.Summary = "Keep current settings; measured usage is below the limits, with partial native memory evidence"
		if native.Samples == 0 {
			f.Missing = []string{"nonheap_used"}
		} else {
			f.Missing = []string{"direct_used"}
		}
	}
}

const amdDeviceMetrics = "amd-device-metrics"

// Usable memory as reported by DCGM, in MiB. A model only enters this table
// after its whole-device telemetry has been qualified. Trial evidence remains
// specific to the workload revision and hardware profile.
var nvidiaCanaryProfiles = map[string]struct{ minMiB, maxMiB float64 }{
	"A100-SXM4-80GB": {78 * 1024, 82 * 1024},
	"Tesla T4":       {15360, 15360},
}

func evaluateGPU(f *Finding, workers int, restarting bool) {
	for _, r := range f.Readings {
		if r.Source == amdDeviceMetrics || (r.Signal == "allocation" && strings.HasPrefix(r.Profile, "amd.com/")) {
			observeAMD(f, workers)
			return
		}
	}
	if workers != 1 {
		f.Missing = append(f.Missing, "one current worker for a numeric change")
	}
	inputs := requiredReadings{finding: f}
	allocation := inputs.require("allocation", "")
	var devices []string
	for _, r := range f.Readings {
		// Workers can carry different extended resources. A partition or an
		// unknown allocation cannot be added to whole-device GPU-hours.
		if r.Signal == "allocation" && r.Profile != "nvidia.com/gpu" {
			f.ResourceHours = nil
		}
		if (r.Source == "dcgm" || r.Source == "device-inventory") && r.Device != "" && !slices.Contains(devices, r.Device) {
			devices = append(devices, r.Device)
		}
	}
	f.Summary = "Hold GPU sizing until device memory and serving demand are attributable"
	if allocation.Samples > 0 {
		if allocation.Profile != "nvidia.com/gpu" {
			f.Missing = append(f.Missing, "dedicated whole-device allocation")
			f.ResourceHours = nil
		} else if allocation.GPUInventory != DedicatedGPUInventory {
			f.Missing = append(f.Missing, "current Kubernetes check for dedicated NVIDIA resources")
		}
	}
	if len(devices) == 0 || allocation.Min != allocation.Max || allocation.Last != float64(len(devices)) {
		f.Missing = append(f.Missing, "one attributed UUID per allocated device")
	}
	idle, active := 0, 0
	residentIdle, clippedIdle := false, false
	var profile string
	var deviceMemory float64
	for _, device := range devices {
		u := inputs.require("utilization", device)
		used := inputs.require("framebuffer_used", device)
		if u.Samples > 0 && used.Samples > 0 && u.Max == 0 && used.Min >= 1024 {
			residentIdle = true
		}
		total := inputs.require("framebuffer_total", device)
		exclusive := inputs.require("exclusive", device)
		if exclusive.Min != 1 || exclusive.Max != 1 || exclusive.Profile != u.Profile {
			f.Missing = append(f.Missing, "exclusive device assignment")
		}
		bounds, supported := nvidiaCanaryProfiles[u.Profile]
		if !supported || used.Profile != u.Profile || total.Profile != u.Profile || total.Min < bounds.minMiB || total.Max > bounds.maxMiB || total.Min != total.Max || used.Max > total.Min {
			f.Missing = append(f.Missing, "verified model and framebuffer capacity for dedicated NVIDIA devices")
			continue
		}

		if profile != "" && (u.Profile != profile || total.Min != deviceMemory) {
			f.Missing = append(f.Missing, "two identical NVIDIA device profiles and capacities")
		}
		profile, deviceMemory = u.Profile, total.Min
		if used.Max >= 0.8*total.Min {
			f.Summary = "Hold GPU count; peak framebuffer use leaves little memory headroom"
			return
		}
		if used.Max == 0 && u.Max == 0 {
			clippedIdle = clippedIdle || used.NonzeroBeforeWindow || u.NonzeroBeforeWindow
			idle++
		}
		if u.Min > 0 && used.Min > 0 {
			active++
		}
	}
	if residentIdle {
		f.Summary = "Idle compute still holds framebuffer memory; keep the GPU"
	}
	queue := inputs.require("queue", "")
	throughput := inputs.require("throughput", "")
	capacity := inputs.require("single_device_capacity", "")
	peak := inputs.require("representative_peak", "")
	if (capacity.Samples > 0 && capacity.Profile != profile) || (peak.Samples > 0 && peak.Profile != profile) {
		f.Missing = append(f.Missing, "one-device trial and demand history for the same GPU model")
	}
	if allocation.Min != 2 || allocation.Max != 2 {
		if !residentIdle && allocation.Samples > 0 && allocation.Profile == "nvidia.com/gpu" {
			f.Summary = "Keep GPU count. A 2-to-1 trial requires two allocated NVIDIA GPUs"
		}
		return
	}
	if len(f.Missing) > 0 {
		return
	}
	switch {
	case residentIdle:
		return
	case restarting:
		f.Missing = append(f.Missing, "running container lifetime for GPU sizing")
		f.Summary = "Hold GPU sizing until the container is running again"
	case clippedIdle:
		f.Summary = "Hold GPU count; the idle window starts with a transition from active compute or resident framebuffer memory"
	case idle != 1 || active != 1:
		f.Summary = "Keep GPU count; the window does not show one unused and one active device"
	case queue.Max > 0:
		f.Summary = "Keep GPU count; requests are waiting"
	case throughput.Min <= 0:
		f.Summary = "Hold GPU sizing until the worker serves sustained traffic"
	case peak.Min < throughput.Max:
		f.Summary = "Hold GPU sizing; current throughput exceeds the verified seven-day demand peak"
	case capacity.Min < peak.Max*1.25:
		f.Summary = "Keep GPU count; one-device capacity lacks headroom over representative demand"
	default:
		f.State = "proposal"
	}
	if f.State != "proposal" {
		return
	}
	f.TrialConfidence = inputs.trialConfidence()
	f.Original = 2
	f.Proposed = 1
	f.Unit = "devices"
	f.Summary = fmt.Sprintf("Canary 2 → 1 whole %s GPUs. One device was unused for 15 min and %.1f requests/s covers the historical peak of %.1f", profile, capacity.Min, peak.Max)
}

// AMD observations retain their source and device identity. A dedicated NVIDIA
// trial, even in the same workload, cannot authorize a change to an AMD GPU.
func observeAMD(f *Finding, workers int) {
	f.Summary = "Review AMD GPU allocation, activity and memory"
	owners := make(map[string]string)
	observedPods := 0
	// Analyze sorts by Pod UID first. Check each container's allocation against
	// its own UUIDs, including when a workload has several current replicas.
	for rows := f.Readings; len(rows) > 0; {
		uid := rows[0].PodUID
		end := 1
		for end < len(rows) && rows[end].PodUID == uid {
			end++
		}
		pod := Finding{At: f.At, Readings: rows[:end]}
		rows = rows[end:]
		observedPods++
		inputs := requiredReadings{finding: &pod}
		allocation := inputs.require("allocation", "")
		if allocation.Profile != "amd.com/gpu" {
			pod.Missing = append(pod.Missing, "whole AMD GPU allocation")
		}
		var devices []string
		for _, r := range pod.Readings {
			if r.Signal == "exclusive" && (r.Min != 1 || r.Max != 1 || r.Gap) {
				pod.Missing = append(pod.Missing, "unambiguous AMD device ownership")
			}
			if r.Source == "dcgm" {
				pod.Missing = append(pod.Missing, "consistent GPU vendor for allocation and telemetry")
			}
			if r.Source == amdDeviceMetrics && !slices.Contains(devices, r.Device) {
				devices = append(devices, r.Device)
			}
		}
		if len(devices) == 0 || allocation.Min != allocation.Max || allocation.Last != float64(len(devices)) {
			pod.Missing = append(pod.Missing, "one attributed AMD device UUID per allocated GPU")
		}
		for _, device := range devices {
			if previous := owners[device]; previous != "" && previous != uid {
				pod.Missing = append(pod.Missing, "unambiguous AMD device ownership")
			}
			owners[device] = uid
			u := inputs.require("utilization", device)
			used := inputs.require("framebuffer_used", device)
			total := inputs.require("framebuffer_total", device)
			if u.Profile == "" || u.Profile != used.Profile || u.Profile != total.Profile || total.Min <= 0 || total.Min != total.Max || used.Max > total.Min {
				pod.Missing = append(pod.Missing, "consistent AMD model and memory capacity")
			}
		}
		for _, missing := range pod.Missing {
			if !slices.Contains(f.Missing, missing) {
				f.Missing = append(f.Missing, missing)
			}
		}
	}
	if observedPods != workers {
		f.Missing = append(f.Missing, "AMD observations for all current workers")
	}
	if len(f.Missing) > 0 {
		// amd.com/gpu can also advertise a partition. Report whole-device hours
		// only when the exporter confirms every allocated physical device.
		f.ResourceHours = nil
		f.Summary = "Hold AMD GPU observation until whole-device data is complete"
		return
	}
	f.State = "observed"
}
