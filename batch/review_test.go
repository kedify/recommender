package batch

import (
	"fmt"
	"slices"
	"testing"
)

func TestComparableExecutionGate(t *testing.T) {
	owner := Owner{Target: Target{Namespace: "ns", Kind: "CronJob", Name: "pages", UID: "parent", Container: "worker"}, Cohort: Cohort{"release-v1", "small"}, Request: 80, CompleteSince: 500, ObservedAt: 50_000}
	baseline := func() []Run {
		var runs []Run
		for i := range 3 {
			at := int64(1000 + i*10_000)
			uid := fmt.Sprint(i)
			runs = append(runs, Run{Cohort: owner.Cohort, UID: uid, Name: "run-" + uid, Created: at, End: at + 6000, Eligible: true, Outcome: "succeeded", SucceededPods: 1, Request: 80, Limit: 200, CPURequestMilli: 100, Pods: []Pod{{UID: "pod-" + uid, Created: at + 100, Scheduled: at + 1000, Started: at + 2000, Finished: at + 5000, Request: 80, ObservedMemory: 110, MatchesTemplate: true, Succeeded: true}}})
		}
		return runs
	}
	review := func(o Owner, r []Run) Review { return Evaluate(o, r, 1, 50_000) }
	good := review(owner, baseline())
	if good.ProposedRequest != 100 || good.Qualified != 3 || good.FastestMS != 6000 || good.SlowestMS != 6000 || good.MemoryByteSeconds != 720 || good.CPUCoreSeconds < 0.899 || good.CPUCoreSeconds > 0.901 {
		t.Fatalf("clean cohort: %+v", good)
	}
	for _, test := range []struct {
		name   string
		change func(*Run)
	}{
		{"changed-template", func(r *Run) { r.Release = "different" }},
		{"mixed-input", func(r *Run) { r.Input = "large" }},
		{"unknown-input", func(r *Run) { r.Input = "" }},
		{"missing-usage", func(r *Run) { r.Pods[0].ObservedMemory = 0 }},
		{"failed", func(r *Run) { r.Outcome = "failed"; r.FailedPods = 1 }},
		{"deadline", func(r *Run) { r.Outcome = "deadline" }},
		{"oom", func(r *Run) { r.Pods[0].OOM = true }},
		{"restarted", func(r *Run) { r.Pods[0].Restarts = 1 }},
		{"retried", func(r *Run) { r.FailedPods = 1 }},
		{"active-without-running-pods", func(r *Run) { r.Pods = nil; r.Outcome = "incomplete"; r.End = 0; r.Active = true }},
		{"deleted-before-completion", func(r *Run) { r.End = 0; r.Outcome = "incomplete" }},
		{"late-watcher", func(r *Run) { r.Eligible = false }},
		{"partial-status", func(r *Run) { r.Pods[0].Finished = 0 }},
		{"different-admitted-request", func(r *Run) { r.Pods[0].Request = 79 }},
		{"admitted-sidecar", func(r *Run) { r.Pods[0].MatchesTemplate = false }},
		{"insufficient-peak", func(r *Run) { r.Pods[0].ObservedMemory = 90 }},
		{"limit-bound", func(r *Run) { r.Limit = 99 }},
		{"duplicate-job", func(r *Run) { r.UID = "0" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			r := baseline()
			test.change(&r[1])
			got := review(owner, r)
			if got.ProposedRequest != 0 || len(got.Runs) < 2 || got.Reason == "" {
				t.Fatalf("unsafe or lost history: %+v", got)
			}
		})
	}
	o := owner
	o.CompleteSince = 15_000
	if review(o, baseline()).ProposedRequest != 0 {
		t.Fatal("crossed collection gap")
	}
	o = owner
	o.ObservedAt = 0
	if review(o, baseline()).ProposedRequest != 0 {
		t.Fatal("missing current owner")
	}
	runs := baseline()
	slices.Reverse(runs)
	if review(owner, runs).Runs[0].UID != good.Runs[0].UID {
		t.Fatal("unstable ordering")
	}
}
