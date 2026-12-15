// Copyright Kedify Inc.
// SPDX-License-Identifier: LicenseRef-Kedify-Commercial-1.0 AND LicenseRef-Kedify-Public-Source-1.0

// Package batch reviews fixed-input Kubernetes executions. Times are Unix milliseconds.
package batch

import (
	"cmp"
	"fmt"
	"slices"
)

const (
	DetectorVersion = "batch-memory-request/v1"
	PolicyVersion   = "fixed-input-three-success/v1"
	Metric          = "kedify_insights_batch_attempt"
	MinRuns         = 3
	MaxDetails      = 24
	FreshnessMS     = 300_000
)

type Target struct {
	Namespace string `json:"namespace"`
	Kind      string `json:"kind"`
	Name      string `json:"name"`
	UID       string `json:"uid"`
	Container string `json:"container"`
}
type Cohort struct {
	Release string `json:"release"`
	Input   string `json:"input"`
}
type Pod struct {
	Receipt *Receipt `json:"receipt,omitempty"`

	CompletedWork   *int64 `json:"completedWork,omitempty"`
	UID             string `json:"uid"`
	Created         int64  `json:"created"`
	Scheduled       int64  `json:"scheduled,omitempty"`
	Started         int64  `json:"started,omitempty"`
	Finished        int64  `json:"finished,omitempty"`
	Restarts        int    `json:"restarts"`
	OOM             bool   `json:"oom"`
	Succeeded       bool   `json:"succeeded"`
	Running         bool   `json:"running"`
	Bound           bool   `json:"bound"`
	MatchesTemplate bool   `json:"matchesTemplate"`
	Request         int64  `json:"requestBytes"`
	ObservedMemory  int64  `json:"observedMemoryBytes,omitempty"`
}
type Run struct {
	Cohort
	ObservedAt      int64  `json:"observedAt,omitempty"`
	UID             string `json:"uid"`
	Name            string `json:"name"`
	Created         int64  `json:"created"`
	End             int64  `json:"end,omitempty"`
	Outcome         string `json:"outcome"`
	Active          bool   `json:"active"`
	Eligible        bool   `json:"eligible"`
	FailedPods      int    `json:"failedPods"`
	SucceededPods   int    `json:"succeededPods"`
	DeadlineSeconds int64  `json:"deadlineSeconds,omitempty"`
	Request         int64  `json:"requestBytes"`
	Limit           int64  `json:"limitBytes"`
	CPURequestMilli int64  `json:"cpuRequestMilli"`
	Pods            []Pod  `json:"pods,omitempty"`
}
type Review struct {
	Queue           *QueueReview `json:"queue,omitempty"`
	OwnerGeneration int64        `json:"ownerGeneration,omitempty"`
	OwnerObservedAt int64        `json:"ownerObservedAt,omitempty"`
	Target
	Cohort
	WindowStart     int64 `json:"windowStart"`
	EvaluatedAt     int64 `json:"evaluatedAt"`
	CurrentRequest  int64 `json:"currentRequestBytes,omitempty"`
	ProposedRequest int64 `json:"proposedRequestBytes,omitempty"`
	Successful      int   `json:"successful"`
	Failed          int   `json:"failed"`
	Incomplete      int   `json:"incomplete"`
	MissingUsage    int   `json:"missingUsage"`
	OtherInputs     int   `json:"otherInputs"`
	OtherRevisions  int   `json:"otherRevisions"`
	Qualified       int   `json:"qualified"`
	FastestMS       int64 `json:"fastestMs,omitempty"`
	SlowestMS       int64 `json:"slowestMs,omitempty"`
	// Sum for attempts with measured container start and finish only.
	MemoryByteSeconds float64 `json:"memoryByteSeconds,omitempty"`
	CPUCoreSeconds    float64 `json:"cpuCoreSeconds,omitempty"`
	TimedAttempts     int     `json:"timedAttempts"`
	Reason            string  `json:"reason"`
	Tradeoff          string  `json:"tradeoff"`
	Runs              []Run   `json:"runs"`
	Omitted           int     `json:"omitted,omitempty"`
}

type Owner struct {
	WaitGoalMS, PollingSeconds int64
	Generation                 int64
	Target
	Cohort
	Request       int64
	ObservedAt    int64
	CompleteSince int64
}

// Evaluate expects one record per Job UID from one cluster and parent UID. Native
// assembly below deduplicates deliveries before this boundary.
func Evaluate(owner Owner, runs []Run, start, at int64) Review {
	r := Review{Target: owner.Target, Cohort: owner.Cohort, CurrentRequest: owner.Request, OwnerObservedAt: owner.ObservedAt, OwnerGeneration: owner.Generation, WindowStart: start, EvaluatedAt: at}
	r.Tradeoff = "A larger memory request reserves more memory for the worker and may increase scheduling delay. Completion time at the proposed request has not been measured."
	proposal := owner.Request + owner.Request/4
	supported := proposal > owner.Request && owner.Request > 0 && owner.Request <= 1<<50
	seen := map[string]bool{}
	podJobs := map[string]string{}
	var inputMismatch, comparable, firstWork, workMismatch string
	conflictingIdentity := false
	var identityWitnesses []string
	var completedWork *int64

	ordered := slices.Clone(runs)
	slices.SortFunc(ordered, compareRuns)
	inWindow := ordered[:0]
	for _, run := range ordered {
		if run.End != 0 && run.End < start || run.Created > at {
			continue
		}
		if run.UID == "" || seen[run.UID] {
			if run.UID != "" && len(identityWitnesses) == 0 {
				identityWitnesses = []string{run.UID}
			}
			conflictingIdentity = true
			continue
		}
		seen[run.UID] = true
		for _, p := range run.Pods {
			if p.UID == "" {
				continue
			}
			if job, known := podJobs[p.UID]; known && job != run.UID {
				if len(identityWitnesses) < 2 {
					identityWitnesses = []string{job, run.UID}
				}
				conflictingIdentity = true
			}
			podJobs[p.UID] = run.UID
		}
		inWindow = append(inWindow, run)
		if run.Input != owner.Input {
			r.OtherInputs++
			if run.Release == owner.Release && inputMismatch == "" {
				inputMismatch = run.UID
			}
			continue
		}
		if run.Release != owner.Release {
			r.OtherRevisions++
			continue
		}
		if comparable == "" {
			comparable = run.UID
		}
		switch run.Outcome {
		case "succeeded":
			r.Successful++
			if d := run.End - run.Created; run.Created > 0 && d > 0 && run.End <= at {
				if r.FastestMS == 0 || d < r.FastestMS {
					r.FastestMS = d
				}
				r.SlowestMS = max(r.SlowestMS, d)
			}
		case "failed", "deadline":
			r.Failed++
		default:
			r.Incomplete++
		}
		usage := false
		for _, p := range run.Pods {
			usage = usage || p.ObservedMemory > 0
			if p.Started > 0 && p.Finished >= p.Started && p.Finished <= at && p.Request > 0 && p.MatchesTemplate {
				sec := float64(p.Finished-p.Started) / 1000
				r.MemoryByteSeconds += sec * float64(p.Request)
				r.CPUCoreSeconds += sec * float64(run.CPURequestMilli) / 1000
				r.TimedAttempts++
			}
		}
		if !usage {
			r.MissingUsage++
		}
		if !supported || run.Created < start || run.Created < owner.CompleteSince || run.Created <= 0 || run.End <= run.Created || run.End > at || !run.Eligible || run.Active || run.Outcome != "succeeded" || run.FailedPods != 0 || run.SucceededPods != 1 || len(run.Pods) != 1 || run.Request != owner.Request || run.Limit <= proposal {
			continue
		}
		p := run.Pods[0]
		if p.CompletedWork != nil {
			if completedWork == nil {
				completedWork = p.CompletedWork
				firstWork = run.UID
			} else if *completedWork != *p.CompletedWork && workMismatch == "" {
				workMismatch = run.UID
			}
		}
		if p.UID != "" && p.MatchesTemplate && p.Succeeded && !p.OOM && p.Restarts == 0 && p.Request == owner.Request && p.ObservedMemory >= proposal && p.Created >= run.Created && p.Scheduled >= p.Created && p.Started >= p.Scheduled && p.Finished > p.Started && p.Finished <= run.End {
			r.Qualified++
		}
	}
	var witnesses []string
	if inputMismatch != "" {
		witnesses = []string{inputMismatch, comparable}
	} else if workMismatch != "" {
		witnesses = []string{firstWork, workMismatch}
	} else if r.Failed == 0 && r.Incomplete == 0 {
		witnesses = identityWitnesses
	}
	r.Runs = inspectableRuns(inWindow, owner.Cohort, witnesses)
	r.Omitted = len(inWindow) - len(r.Runs)
	unconfirmed := owner.UID == "" || owner.Container == "" || owner.Release == "" || owner.ObservedAt <= 0 || owner.ObservedAt < at-FreshnessMS || owner.ObservedAt > at || owner.CompleteSince <= 0
	if owner.Kind == "ScaledJob" && owner.WaitGoalMS > 0 {
		r.Queue = reviewQueue(owner, r, unconfirmed || conflictingIdentity)
	}
	switch {
	case unconfirmed:
		r.Reason = "Hold until the current owner, template and collection history are confirmed."
	case inputMismatch != "" || workMismatch != "":
		r.Reason = "Hold because different inputs or completed work were observed at this template."
	case owner.Input == "":
		r.Reason = "Hold until a fixed input class is identified."
	case r.Failed > 0:
		r.Reason = "Investigate the failed execution and its Pod attempts before changing the memory request."
	case r.Incomplete > 0:
		r.Reason = "Hold until the incomplete executions have a terminal outcome."
	case conflictingIdentity:
		r.Reason = "Hold because an execution was reported with conflicting identity."
	case r.MissingUsage > 0:
		r.Reason = "Hold because a comparable execution has no eligible memory observation."
	case r.Successful < MinRuns:
		r.Reason = fmt.Sprintf("Hold until at least %d comparable executions have succeeded.", MinRuns)
	case !supported || r.Qualified != r.Successful:
		r.Reason = "Hold because the executions do not consistently support a larger reservation at the current setting."
	default:
		r.ProposedRequest = proposal
		r.Reason = fmt.Sprintf("Review a 25%% memory request increase. Each of %d comparable successful runs used at least the proposed reservation.", r.Qualified)
	}
	return r
}

// Keep current activity visible and reserve detail slots for the failures
// behind the hold. The input is already deduplicated and ordered newest first.
func inspectableRuns(runs []Run, cohort Cohort, witnesses []string) []Run {
	if len(runs) <= MaxDetails {
		return append([]Run(nil), runs...)
	}
	var witnessesToKeep, failed, incomplete, missingUsage, retried, other []Run
	for _, run := range runs[1:] {
		group := &other
		if slices.Contains(witnesses, run.UID) {
			group = &witnessesToKeep
		} else if run.Cohort == cohort {
			switch {
			case run.Outcome == "failed" || run.Outcome == "deadline":
				group = &failed
			case run.Outcome != "succeeded":
				group = &incomplete
			case !slices.ContainsFunc(run.Pods, func(p Pod) bool { return p.ObservedMemory > 0 }):
				group = &missingUsage
			case run.FailedPods > 0 || slices.ContainsFunc(run.Pods, func(p Pod) bool { return p.OOM || p.Restarts > 0 }):
				group = &retried
			}
		}
		if len(*group) < MaxDetails-1 {
			*group = append(*group, run)
		}
	}
	details := make([]Run, 1, MaxDetails)
	details[0] = runs[0]
	for _, group := range [][]Run{witnessesToKeep, failed, incomplete, missingUsage, retried, other} {
		details = append(details, group[:min(len(group), MaxDetails-len(details))]...)
	}
	slices.SortFunc(details, compareRuns)
	return details
}

func compareRuns(a, b Run) int {
	if o := cmp.Compare(b.Created, a.Created); o != 0 {
		return o
	}
	return cmp.Or(cmp.Compare(a.UID, b.UID), cmp.Compare(b.ObservedAt, a.ObservedAt), cmp.Compare(a.Release, b.Release), cmp.Compare(a.Input, b.Input), cmp.Compare(a.Name, b.Name))
}
