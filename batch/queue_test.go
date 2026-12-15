// Copyright Kedify Inc.
// SPDX-License-Identifier: LicenseRef-Kedify-Commercial-1.0 AND LicenseRef-Kedify-Public-Source-1.0

package batch

import (
	"fmt"
	"strings"
	"testing"
)

func TestIsolatedWait(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*Owner, []Run)
		reason string
	}{
		{"isolated", nil, "Try spec.pollingInterval"},
		{"no misses", func(_ *Owner, r []Run) {
			for i := range r {
				r[i].Pods[0].Receipt.Enqueued = r[i].Created - 900
			}
		}, "No observed wait"},
		{"few misses", func(_ *Owner, r []Run) { r[1].Pods[0].Receipt.Enqueued = r[1].Created + 100 }, "Fewer than three"},
		{"active without running Pod", func(_ *Owner, r []Run) { r[1].Active = true; r[1].Pods = nil }, "active Jobs"},
		{"drained while active", func(_ *Owner, r []Run) { r[1].Active = true }, "empty queue"},
		{"busy", func(_ *Owner, r []Run) { r[0].Pods[0].Receipt.Remaining = 1 }, "items remained"},
		{"overlap", func(_ *Owner, r []Run) { r[0].End = r[1].Created - 10000 }, "overlapped"},
		{"long startup", func(_ *Owner, r []Run) {
			p := &r[0].Pods[0]
			p.Receipt.Claimed += 8000
			p.Receipt.Completed += 8000
			p.Finished += 8000
			r[0].End += 8000
		}, "too little"},
		{"admission", func(_ *Owner, r []Run) { r[0].Pods[0].Receipt.Enqueued -= 3000 }, "full poll"},
		{"different generation", func(o *Owner, _ []Run) { o.Generation++ }, "same queue"},
		{"late sample", func(_ *Owner, r []Run) { r[1].Pods[0].Receipt.Completed += 2000 }, "clock"},
		{"budget", func(o *Owner, _ []Run) { o.WaitGoalMS = 8200 }, "three times"},
		{"late coverage", func(o *Owner, _ []Run) { o.CompleteSince = 9000 }, "predates"},
		{"input", func(_ *Owner, r []Run) { r[1].Input = "heavy" }, "different inputs"},
		{"work", func(_ *Owner, r []Run) { r[0].Pods[0].CompletedWork = nil }, "one completed item"},
		{"retry", func(_ *Owner, r []Run) { r[1].FailedPods = 1 }, "retried"},
		{"stale", func(o *Owner, _ []Run) { o.ObservedAt = 0 }, "current owner"},
		{"unsupported trigger", func(o *Owner, _ []Run) { o.PollingSeconds = 0 }, "unpaused"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := Owner{Target: Target{Namespace: "ns", Name: "worker", Kind: "ScaledJob", UID: "sj", Container: "app"}, Cohort: Cohort{"release", "fixed"}, Generation: 3, WaitGoalMS: 9500, PollingSeconds: 15, Request: 80, CompleteSince: 1, ObservedAt: 100000}
			var runs []Run
			for i := range 3 {
				at := int64(20000 + i*30000)
				r := successfulRun(o.Cohort, fmt.Sprint(i), at)
				p := &r.Pods[0]
				p.Receipt = &Receipt{Generation: 3, Enqueued: at - 13500, Claimed: at + 2800, Completed: at + 5500}
				one := int64(1)
				p.CompletedWork = &one
				runs = append(runs, r)
			}
			if tc.change != nil {
				tc.change(&o, runs)
			} else {
				runs[0].Pods[0].ObservedMemory = 0
			}
			got := Evaluate(o, runs, 1, 100000)
			q := got.Queue
			if q == nil || !strings.Contains(q.Reason, tc.reason) {
				t.Fatalf("queue %+v", q)
			}
			if tc.change == nil {
				if q.ProposedSeconds != 5 || q.Misses != 3 || q.Drained != 3 || q.MaxWaitMS != 16300 || q.ItemsPerWorkerSecond != 3000.0/8100 || got.ProposedRequest != 0 {
					t.Fatalf("queue %+v, memory %d", q, got.ProposedRequest)
				}
				// The oldest Job starts at 20s and ends at 26s.
				partial := Evaluate(o, runs, 21000, 100000).Queue
				if partial == nil || partial.Items != 0 || partial.ProposedSeconds != 0 || !strings.Contains(partial.Reason, "predates") {
					t.Fatalf("window crosses a run: %+v", partial)
				}
			} else if q.ProposedSeconds != 0 {
				t.Fatalf("unexpected trial %+v", q)
			}
			if q.Items != 0 && q.Items != len(runs) || q.Items == 0 && (q.Misses != 0 || q.Drained != 0 || q.MaxWaitMS != 0 || q.MaxJobToClaimMS != 0) {
				t.Fatalf("partial totals after incomplete assessment: %+v", q)
			}
			if tc.name == "busy" && got.ProposedRequest == 0 {
				t.Fatal("queue hold suppressed memory review")
			}
			o.WaitGoalMS = 0
			if Evaluate(o, runs, 1, 100000).Queue != nil {
				t.Fatal("unexpected queue study without a goal")
			}
		})
	}
}

func TestReceiptNeedsEveryFieldAtOneTick(t *testing.T) {
	labels := map[string]string{"namespace": "ns", "workloadKind": "ScaledJob", "workloadName": "worker", "workloadUID": "parent", "container": "app", "release": "r1", "input": "fixed", "jobUID": "j", "jobName": "job", "podUID": "p"}
	var n Native
	add := func(at int64, k string, value float64) { labels["observation"] = k; n.Add(labels, at, value) }
	add(8, "queue_remaining", 0)
	for k, v := range map[string]float64{"queue_generation": 1, "queue_enqueued_ms": 2, "queue_claimed_ms": 3, "queue_completed_ms": 4} {
		add(9, k, v)
	}
	receipt := func() *Receipt { return n.Reviews(1, 10)[0].Runs[0].Pods[0].Receipt }
	if receipt() != nil {
		t.Fatal("reused an old zero")
	}
	add(9, "queue_remaining", 0)
	if e := receipt(); e == nil || e.Completed != 4 || e.Remaining != 0 {
		t.Fatalf("lost measured zero %+v", e)
	}
	add(9, "queue_remaining", 1)
	if receipt() != nil {
		t.Fatal("conflicting receipt")
	}
}
