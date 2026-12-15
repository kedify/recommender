// Copyright Kedify Inc.
// SPDX-License-Identifier: LicenseRef-Kedify-Commercial-1.0 AND LicenseRef-Kedify-Public-Source-1.0

package batch

import (
	"cmp"
	"math"
	"slices"
)

type recordKey struct {
	Target
	Cohort
	job, name string
}
type fields map[string]int64
type snapshot struct {
	at, first int64
	conflict  bool
	values    fields
}

func (s *snapshot) put(key string, value, at int64) {
	if s.first == 0 || at < s.first {
		s.first = at
	}
	if at < s.at {
		return
	}
	if at > s.at || s.values == nil {
		s.at = at
		s.values = fields{}
		s.conflict = false
	}
	if old, exists := s.values[key]; exists && old != value {
		s.conflict = true
		value = max(old, value)
	}
	s.values[key] = value
}

type podRecord struct {
	snapshot
	peak, peakAt, firstMemoryAt int64
}

type record struct {
	job  snapshot
	pods map[string]*podRecord
}

// Native deduplicates watch deliveries by Job and Pod UID. Each object has
// its own source clock because a Pod may be pruned before the Job finishes.
// A verified working-set observation remains a lower bound for that Pod.
type Native struct{ records map[recordKey]*record }

func (n *Native) Add(labels map[string]string, at int64, value float64) {
	if at <= 0 || math.IsNaN(value) || math.IsInf(value, 0) || value < 0 || value > 1<<53 || value != math.Trunc(value) {
		return
	}
	t := Target{labels["namespace"], labels["workloadKind"], labels["workloadName"], labels["workloadUID"], labels["container"]}
	if t.Kind != "Job" && t.Kind != "CronJob" && t.Kind != "ScaledJob" || t.Name == "" || t.Namespace == "" || t.UID == "" || t.Container == "" || labels["release"] == "" {
		return
	}
	key := recordKey{t, Cohort{labels["release"], labels["input"]}, labels["jobUID"], labels["jobName"]}
	if n.records == nil {
		n.records = map[recordKey]*record{}
	}
	r := n.records[key]
	if r == nil {
		r = &record{pods: map[string]*podRecord{}}
		n.records[key] = r
	}
	field := labels["observation"]
	uid := labels["podUID"]
	if uid == "" {
		r.job.put(field, int64(value), at)
		return
	}
	if r.pods[uid] == nil {
		r.pods[uid] = &podRecord{}
	}
	pod := r.pods[uid]
	if field == "observed_memory_bytes" {
		if pod.firstMemoryAt == 0 || at < pod.firstMemoryAt {
			pod.firstMemoryAt = at
		}
		if int64(value) > pod.peak || int64(value) == pod.peak && at < pod.peakAt {
			pod.peak, pod.peakAt = int64(value), at
		}
		return
	}
	pod.put(field, int64(value), at)
}
func (f fields) has(keys ...string) bool {
	for _, k := range keys {
		if _, ok := f[k]; !ok {
			return false
		}
	}
	return true
}

func (r record) run(k recordKey, start, at int64) (Run, bool) {
	var f fields
	var observedAt int64
	if r.job.at >= start && r.job.at <= at {
		f = r.job.values
		observedAt = r.job.at
	}
	run := Run{ObservedAt: observedAt, Cohort: k.Cohort, UID: k.job, Name: k.name, Created: f["created_ms"], End: f["end_ms"], Active: f["active_job"] == 1, Eligible: !r.job.conflict && f["single_execution"] == 1 && f.has("failed_pods", "succeeded_pods", "active_job"),
		FailedPods: int(f["failed_pods"]), SucceededPods: int(f["succeeded_pods"]), DeadlineSeconds: f["deadline_seconds"], Request: f["request_bytes"], Limit: f["limit_bytes"], CPURequestMilli: f["cpu_request_milli"]}
	switch f["outcome"] {
	case 1:
		run.Outcome = "succeeded"
	case 2:
		run.Outcome = "failed"
	case 3:
		run.Outcome = "deadline"
	default:
		run.Outcome = "incomplete"
	}
	for uid, snapshot := range r.pods {
		if snapshot.at < start || snapshot.at > at {
			// A later status must not erase a known attempt from an earlier review.
			statusOverlaps := snapshot.at > at && snapshot.first <= at
			memoryOverlaps := snapshot.firstMemoryAt > 0 && snapshot.firstMemoryAt <= at && snapshot.peakAt >= start
			if statusOverlaps || memoryOverlaps {
				run.Pods = append(run.Pods, Pod{UID: uid})
			}
			continue
		}
		var peak int64
		if snapshot.peakAt >= start && snapshot.peakAt <= at {
			peak = snapshot.peak
		}
		if f == nil {
			run.ObservedAt = max(run.ObservedAt, snapshot.at)
		}
		p := snapshot.values
		var work *int64
		if v, ok := p["completed_work"]; ok {
			work = &v
		}
		var receipt *Receipt
		if k.Kind == "ScaledJob" && !snapshot.conflict && p.has("queue_generation", "queue_enqueued_ms", "queue_claimed_ms", "queue_remaining", "queue_completed_ms") {
			receipt = &Receipt{Generation: p["queue_generation"], Enqueued: p["queue_enqueued_ms"], Claimed: p["queue_claimed_ms"], Remaining: p["queue_remaining"], Completed: p["queue_completed_ms"]}
		}
		run.Pods = append(run.Pods, Pod{Receipt: receipt, CompletedWork: work, UID: uid, Created: p["pod_created_ms"], Scheduled: p["scheduled_ms"], Started: p["started_ms"], Finished: p["finished_ms"], Restarts: int(p["restarts"]), OOM: p["oom"] == 1, Succeeded: p["pod_succeeded"] == 1, Running: p["pod_running"] == 1, Bound: p["pod_scheduled"] == 1, MatchesTemplate: !snapshot.conflict && p["pod_matches_template"] == 1 && p.has("oom", "restarts"), Request: p["pod_request_bytes"], ObservedMemory: peak})
	}
	slices.SortFunc(run.Pods, func(a, b Pod) int { return cmp.Compare(a.UID, b.UID) })
	// Streaming adapters normally bound the input at evaluation time. If a
	// later delivery replaced the last in-window snapshot, retain the execution
	// as incomplete unless its creation or finish rules out overlap. A partial
	// delivery may omit creation time.
	if f == nil && r.job.at > at {
		created, end := r.job.values["created_ms"], r.job.values["end_ms"]
		if created <= at && (end == 0 || end >= start) {
			run.Created = created
			return run, true
		}
	}
	return run, len(f) > 0 || len(run.Pods) > 0
}

func (n *Native) Reviews(start, at int64) []Review {
	owners := map[Target]Owner{}
	replacedOwner := map[Target]bool{}
	runs := map[Target][]Run{}
	for k, r := range n.records {
		if k.job != "" || k.name != "" {
			if run, ok := r.run(k, start, at); ok {
				runs[k.Target] = append(runs[k.Target], run)
			}
			continue
		}
		if r.job.at > at && r.job.first > 0 && r.job.first <= at {
			// A later heartbeat replaced this cohort's earlier owner state.
			// An older cohort cannot establish which template was current at at.
			replacedOwner[k.Target] = true
		}
		if r.job.at > at || r.job.at < start {
			continue
		}
		owner := Owner{WaitGoalMS: r.job.values["queue_wait_goal_ms"], PollingSeconds: r.job.values["queue_poll_seconds"], Target: k.Target, Cohort: k.Cohort, Request: r.job.values["current_request_bytes"], ObservedAt: r.job.at, CompleteSince: r.job.values["complete_since_ms"], Generation: r.job.values["owner_generation"]}
		if r.job.conflict {
			owner.CompleteSince = 0
		}
		old := owners[k.Target]
		if old.ObservedAt > owner.ObservedAt {
			continue
		}
		if old.ObservedAt == owner.ObservedAt && old.Cohort != owner.Cohort {
			if cmp.Or(cmp.Compare(old.Release, owner.Release), cmp.Compare(old.Input, owner.Input)) < 0 {
				owner = old
			}
			owner.CompleteSince = 0
		}
		owners[k.Target] = owner
	}
	for target := range owners {
		if _, exists := runs[target]; !exists {
			runs[target] = nil
		}
	}
	var out []Review
	for target, list := range runs {
		owner, ok := owners[target]
		if !ok {
			// Keep the latest observed cohort visible as an investigation after the
			// collector loses the owner. Its absent heartbeat prevents a proposal.
			slices.SortFunc(list, compareRuns)
			owner = Owner{Target: target, Cohort: list[0].Cohort}
		}
		if replacedOwner[target] {
			owner.CompleteSince = 0
		}
		out = append(out, Evaluate(owner, list, start, at))
	}
	slices.SortFunc(out, func(a, b Review) int {
		return cmp.Or(cmp.Compare(a.Namespace, b.Namespace), cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.Name, b.Name), cmp.Compare(a.UID, b.UID), cmp.Compare(a.Container, b.Container))
	})
	return out
}
