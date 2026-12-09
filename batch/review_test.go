package batch

import (
	"fmt"
	"slices"
	"testing"
)

func successfulRun(cohort Cohort, uid string, at int64) Run {
	return Run{
		Cohort: cohort, UID: uid, Name: "run-" + uid, Created: at, End: at + 6000, Eligible: true,
		Outcome: "succeeded", SucceededPods: 1, Request: 80, Limit: 200, CPURequestMilli: 100,
		Pods: []Pod{{UID: "pod-" + uid, Created: at + 100, Scheduled: at + 1000, Started: at + 2000,
			Finished: at + 5000, Request: 80, ObservedMemory: 110, MatchesTemplate: true, Succeeded: true}},
	}
}

func TestComparableExecutionGate(t *testing.T) {
	owner := Owner{Target: Target{Namespace: "ns", Kind: "CronJob", Name: "pages", UID: "parent", Container: "worker"}, Cohort: Cohort{"release-v1", "small"}, Request: 80, CompleteSince: 500, ObservedAt: 50_000}
	baseline := func() []Run {
		var runs []Run
		for i := range 3 {
			at := int64(1000 + i*10_000)
			runs = append(runs, successfulRun(owner.Cohort, fmt.Sprint(i), at))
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
		{"duplicate-pod", func(r *Run) { r.Pods[0].UID = "pod-0" }},
		{"equal-limit", func(r *Run) { r.Limit = 100 }},
		{"unset-limit", func(r *Run) { r.Limit = 0 }},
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

func TestFailedExecutionsRemainInspectable(t *testing.T) {
	owner := Owner{Target: Target{UID: "owner", Container: "worker"}, Cohort: Cohort{"v1", "fixed"}, Request: 80, ObservedAt: 300_000, CompleteSince: 1}
	failed := Run{Cohort: owner.Cohort, UID: "failure", Created: 2, End: 3, Outcome: "failed", Pods: []Pod{{UID: "oom-pod", OOM: true}}}
	deadline := Run{Cohort: owner.Cohort, UID: "deadline", Created: 4, End: 5, Outcome: "deadline", DeadlineSeconds: 30}
	var runs []Run
	for i := range MaxDetails {
		runs = append(runs, successfulRun(owner.Cohort, fmt.Sprint(i), int64(1000+i*10_000)))
	}
	// A newer failure at another revision must not displace a comparable failure.
	runs = append(runs, Run{Cohort: Cohort{"old", "fixed"}, UID: "unrelated", Created: 6, Outcome: "failed"})
	if clean := Evaluate(owner, runs, 1, owner.ObservedAt); clean.ProposedRequest != 100 || clean.Qualified != MaxDetails {
		t.Fatalf("comparable successes must support the proposal: %+v", clean)
	}
	got := Evaluate(owner, append(runs, failed, deadline), 1, owner.ObservedAt)
	if len(got.Runs) != MaxDetails || got.Omitted != 3 || got.Failed != 2 || got.Qualified != MaxDetails || got.Successful != MaxDetails || got.OtherRevisions != 1 || got.ProposedRequest != 0 {
		t.Fatalf("incorrect window counts or decision: %+v", got)
	}
	last := got.Runs[MaxDetails-2:]
	if got.Runs[0].UID != fmt.Sprint(MaxDetails-1) || last[0].UID != deadline.UID || last[0].DeadlineSeconds != 30 || last[1].UID != failed.UID || len(last[1].Pods) != 1 || !last[1].Pods[0].OOM {
		t.Fatalf("missing investigation details: %+v", got.Runs)
	}
}

func TestFailureDetailOverflowKeepsLatestActivity(t *testing.T) {
	owner := Owner{Cohort: Cohort{"v1", "fixed"}}
	runs := []Run{
		{Cohort: owner.Cohort, UID: "active", Created: 100, Outcome: "incomplete", Active: true},
		{Cohort: owner.Cohort, UID: "recovered", Created: 80, Outcome: "succeeded", FailedPods: 1},
	}
	for i := range MaxDetails + 1 {
		runs = append(runs, Run{Cohort: owner.Cohort, UID: fmt.Sprint(i), Created: int64(i + 1), Outcome: "failed"})
	}
	got := Evaluate(owner, runs, 1, 1000)
	if len(got.Runs) != MaxDetails || got.Omitted != 3 || got.Failed != MaxDetails+1 || got.Incomplete != 1 || got.Runs[0].UID != "active" || got.Runs[MaxDetails-1].UID != "2" || !slices.IsSortedFunc(got.Runs, compareRuns) {
		t.Fatalf("incorrect bounded details: %+v", got)
	}
}

func TestComparableFailuresAndRecoveredAttemptsOutrankOtherCohorts(t *testing.T) {
	cohort := Cohort{"v1", "fixed"}
	runs := []Run{
		{Cohort: cohort, UID: "latest", Created: 100, Outcome: "succeeded"},
		{Cohort: cohort, UID: "deadline", Created: 1, Outcome: "deadline"},
		{Cohort: cohort, UID: "retried", Created: 2, Outcome: "succeeded", FailedPods: 1},
		{Cohort: cohort, UID: "oom", Created: 3, Outcome: "succeeded", Pods: []Pod{{UID: "lost-pod", OOM: true}}},
		{Cohort: cohort, UID: "restart", Created: 4, Outcome: "succeeded", Pods: []Pod{{UID: "worker", Restarts: 1}}},
	}
	for i := range 2 * MaxDetails {
		other := Cohort{"old", "fixed"}
		if i%2 == 0 {
			other = Cohort{"v1", "large"}
		}
		runs = append(runs, Run{Cohort: other, UID: fmt.Sprint(i), Created: int64(10 + i), Outcome: "failed"})
	}
	got := Evaluate(Owner{Cohort: cohort}, runs, 1, 1000)
	if len(got.Runs) != MaxDetails || got.Omitted != len(runs)-MaxDetails || got.Failed != 1 {
		t.Fatalf("unexpected detail accounting: %+v", got)
	}
	for i, uid := range []string{"restart", "oom", "retried", "deadline"} {
		if got.Runs[MaxDetails-4+i].UID != uid {
			t.Fatalf("missing comparable attempt %s: %+v", uid, got.Runs)
		}
	}
}

func TestOldHoldReasonsRemainInspectable(t *testing.T) {
	owner := Owner{Target: Target{UID: "owner", Container: "worker"}, Cohort: Cohort{"release", "fixed"}, Request: 80, CompleteSince: 1, ObservedAt: 50000}
	for _, outcome := range []string{"incomplete", "succeeded"} {
		var runs []Run
		for i := range MaxDetails + 1 {
			runs = append(runs, successfulRun(owner.Cohort, fmt.Sprint(i), 1000+int64(i)))
		}
		old := successfulRun(owner.Cohort, "old", 10)
		old.Outcome = outcome
		old.Pods = nil
		runs = append(runs, old)
		r := Evaluate(owner, runs, 1, 50000)
		if r.ProposedRequest != 0 || len(r.Runs) != MaxDetails || r.Runs[MaxDetails-1].UID != "old" {
			t.Fatalf("lost hold: %+v", r)
		}
	}
	partial := successfulRun(owner.Cohort, "partial", 0)
	if r := Evaluate(owner, []Run{partial}, 1, 50000); r.FastestMS != 0 || r.SlowestMS != 0 {
		t.Fatalf("duration without creation: %+v", r)
	}
}

func TestMixedInputOrWorkKeepsBothExamples(t *testing.T) {
	owner := Owner{Target: Target{UID: "owner", Container: "worker"}, Cohort: Cohort{"release", "small"}, Request: 80, CompleteSince: 1, ObservedAt: 50000}
	for _, mixedInput := range []bool{false, true} {
		var runs []Run
		one, two := int64(1), int64(2)
		for i := range MaxDetails + 6 {
			r := successfulRun(owner.Cohort, fmt.Sprint(i), 100+int64(i))
			r.Pods[0].CompletedWork = &one
			runs = append(runs, r)
		}
		if mixedInput {
			runs[0].Input = "large"
		} else {
			runs[0].Pods[0].CompletedWork = &two
		}
		got := Evaluate(owner, runs, 1, 50000)
		if got.ProposedRequest != 0 || len(got.Runs) != MaxDetails || got.Runs[len(got.Runs)-1].UID != "0" {
			t.Fatalf("missing mixed-input/work example: %+v", got)
		}
	}
}

func TestSharedPodIdentityKeepsBothJobs(t *testing.T) {
	owner := Owner{Target: Target{UID: "owner", Container: "worker"}, Cohort: Cohort{"release", "fixed"}, Request: 80, CompleteSince: 1, ObservedAt: 50000}
	var runs []Run
	for i := range MaxDetails + 6 {
		runs = append(runs, successfulRun(owner.Cohort, fmt.Sprint(i), 100+int64(i)))
	}
	runs[0].Pods[0].UID = runs[1].Pods[0].UID
	got := Evaluate(owner, runs, 1, owner.ObservedAt)
	if got.ProposedRequest != 0 || len(got.Runs) != MaxDetails || got.Runs[MaxDetails-2].UID != "1" || got.Runs[MaxDetails-1].UID != "0" || got.Runs[MaxDetails-1].Pods[0].UID != got.Runs[MaxDetails-2].Pods[0].UID {
		t.Fatalf("missing conflicting Jobs: %+v", got)
	}
}
