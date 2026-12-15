// Copyright Kedify Inc.
// SPDX-License-Identifier: LicenseRef-Kedify-Commercial-1.0 AND LicenseRef-Kedify-Public-Source-1.0

package batch

import "fmt"

// Receipt records one producer timestamp and one successful worker's
// observations. A missing field, including remaining depth, omits the receipt.
type Receipt struct {
	Generation int64 `json:"generation"`
	Enqueued   int64 `json:"enqueued"`
	Claimed    int64 `json:"claimed"`
	Remaining  int64 `json:"remaining"`
	Completed  int64 `json:"completed"`
}

// QueueReview is historical evidence for a manual trial. It does not change
// the decision or the target of the memory recommendation.
type QueueReview struct {
	Policy               string  `json:"policy"`
	WaitGoalMS           int64   `json:"waitGoalMs"`
	PollingSeconds       int64   `json:"pollingSeconds,omitempty"`
	ProposedSeconds      int64   `json:"proposedSeconds,omitempty"`
	Items                int     `json:"items"`
	Misses               int     `json:"misses"`
	Drained              int     `json:"drained"`
	MaxWaitMS            int64   `json:"maxWaitMs,omitempty"`
	MaxJobToClaimMS      int64   `json:"maxJobToClaimMs,omitempty"`
	ItemsPerWorkerSecond float64 `json:"itemsPerWorkerSecond,omitempty"`
	Reason               string  `json:"reason"`
}

func reviewQueue(o Owner, r Review, unconfirmed bool) *QueueReview {
	q := &QueueReview{Policy: "isolated-item-wait/v1", WaitGoalMS: o.WaitGoalMS, PollingSeconds: o.PollingSeconds}
	switch {
	case unconfirmed || o.Generation <= 0 || r.Omitted != 0:
		q.Reason = "Check the current owner, revision and complete execution history for this window."
	case o.PollingSeconds < 1 || o.PollingSeconds > 86400 || o.WaitGoalMS > 86400000:
		q.Reason = "Check the wait goal and controller. Use one ready, unpaused Redis list trigger with explicit polling and one item per Job."
	case o.Input == "" || r.OtherInputs > 0:
		q.Reason = "Separate different inputs and select a fixed work class before comparing queue waits."
	default:
		q.Reason = q.assess(o, r)
	}
	return q
}

func (q *QueueReview) assess(o Owner, r Review) string {
	// The retained runs are ordered newest first. Even a successful worker can
	// leave a queue behind it. Neither Job nor Pod counts measure arrivals.
	var nextArrival, service int64
	var overlap, unexplained, lateClaim bool
	// Publish totals only once every comparable run has been checked.
	counts := *q
	for _, run := range r.Runs {
		if run.Active || run.Outcome == "incomplete" {
			return "Wait for active Jobs to finish. Check pending Pods separately. Even an empty queue can have work in progress."
		}
		if run.Cohort != o.Cohort {
			continue
		}
		if !run.Eligible || run.FailedPods != 0 || run.SucceededPods != 1 || len(run.Pods) != 1 || run.Outcome != "succeeded" {
			return "Use single successful executions without failed or retried attempts."
		}
		p := run.Pods[0]
		if p.UID == "" || !p.MatchesTemplate || p.Restarts != 0 || p.OOM || !p.Succeeded || p.Running || p.CompletedWork == nil || *p.CompletedWork != 1 {
			return "Confirm one completed item per matching worker, with no restarts or retries."
		}
		e := p.Receipt
		if e == nil || e.Generation != o.Generation || e.Remaining < 0 {
			return "Collect a complete worker receipt from the same queue and ScaledJob generation for every comparable run."
		}
		if min(e.Enqueued, run.Created) < max(o.CompleteSince, r.WindowStart) {
			return "An item or Job predates the available history. Compare a window that covers each run from enqueue to completion."
		}
		// Job and Pod timestamps have whole-second resolution. Enqueue can
		// appear just after creation, and completion just after reported exit.
		if e.Enqueued >= run.Created+1000 || e.Claimed < e.Enqueued || e.Claimed < p.Started || e.Completed <= e.Claimed || e.Completed >= p.Finished+1000 || e.Completed > r.EvaluatedAt ||
			p.Created < run.Created || p.Scheduled < p.Created || p.Started < p.Scheduled || p.Finished < p.Started || run.End < p.Finished || run.End > o.ObservedAt || e.Completed > o.ObservedAt {
			return "Check clock alignment from enqueue through scheduling, claim and completion."
		}
		if nextArrival != 0 && run.End+1000 > nextArrival {
			overlap = true
		}
		nextArrival = e.Enqueued
		wait := e.Claimed - e.Enqueued
		if wait > counts.WaitGoalMS {
			counts.Misses++
			lateClaim = lateClaim || run.Created-e.Enqueued <= e.Claimed-run.Created
		}
		if e.Remaining == 0 {
			counts.Drained++
		}
		if run.Created-e.Enqueued > counts.PollingSeconds*1000 {
			unexplained = true
		}
		counts.Items++
		counts.MaxWaitMS = max(counts.MaxWaitMS, wait)
		counts.MaxJobToClaimMS = max(counts.MaxJobToClaimMS, e.Claimed-run.Created)
		service += e.Completed - e.Claimed
	}
	*q = counts
	if q.Items >= MinRuns {
		q.ItemsPerWorkerSecond = float64(q.Items) * 1000 / float64(service)
	}
	// Reserve one second for dispatch jitter. This is an experiment, not
	// a latency bound. Never clip a candidate to a value that misses the goal.
	trial := (q.WaitGoalMS - q.MaxJobToClaimMS - 1000) / 1000
	switch {
	case q.Items < MinRuns:
		return "Collect at least three successful one-item runs with measured waits."
	case q.Drained != q.Items || overlap:
		return "Work overlapped or items remained after a claim. Compare burst size and worker capacity before changing polling."
	case q.Misses == 0:
		return "No observed wait exceeded the goal. Keep polling unchanged and compare other arrival times."
	case q.Misses < MinRuns:
		return "Fewer than three waits missed the goal. Check more arrivals before polling faster."
	case trial < 1:
		return "Check scheduling and worker startup first. Time from Job creation to claim leaves too little of the wait budget."
	case lateClaim:
		return "Check scheduling and worker startup first. Most of a missed wait occurred after Job creation."
	case unexplained:
		return "Enqueue to Job creation exceeded a full poll. Check scaler health and Job admission first."
	case trial >= q.PollingSeconds || 3*trial < q.PollingSeconds:
		return "No shorter interval fits the measured budget within the trial limit of three times the current poll rate."
	}
	q.ProposedSeconds = trial
	return fmt.Sprintf("Try spec.pollingInterval from %ds to %ds in a canary with its own queue. Subtract the slowest Job-to-claim time and a 1s reserve from the wait goal, then round down. Polling rises from %.3g to %.3g checks/min. Compare waits, trigger load and errors at different arrival times. Revert if waits or errors increase. Leave concurrency unchanged.", q.PollingSeconds, trial, 60/float64(q.PollingSeconds), 60/float64(trial))
}
