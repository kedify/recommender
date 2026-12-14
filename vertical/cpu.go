// Copyright Kedify Inc.
// SPDX-License-Identifier: LicenseRef-Kedify-Commercial-1.0 AND LicenseRef-Kedify-Public-Source-1.0

// Package vertical reviews existing vertical controller settings from scoped observations.
package vertical

import (
	"math"
	"time"

	"github.com/kedify/recommender/analysis"
)

// CPUInput concerns one regular container in one Pod lifetime. The caller verifies
// controller and workload identity before supplying observations. CPU is in mCPU.
// Limit must be an observed, positive running CPU limit. An unknown or
// absent limit cannot establish a finite operating range for this review.
// Samples are source observations in increasing order, never interpolated.
type CPUInput struct {
	At, StartedAt                                                          int64
	Baseline, Applied, Allocated, Limit                                    int64
	Min, Max                                                               int64 // Existing PRA constraints. Zero means absent.
	TargetPercent, ScaleUpPercent                                          int64
	ConfirmedIncrease, Exclusive, OOMHistoryComplete, OOM, RestartRequired bool
	Samples                                                                []analysis.Sample
}

type CPUReview struct {
	Reason    string     `json:"reason"`
	Samples   int        `json:"samples"`
	FirstAt   int64      `json:"firstAt,omitempty"`
	LastAt    int64      `json:"lastAt,omitempty"`
	MaxGapMS  int64      `json:"maxGapMs,omitempty"`
	Episodes  int        `json:"episodes"`
	PeakMilli int64      `json:"peakMilli,omitempty"`
	Bounds    *CPUBounds `json:"bounds,omitempty"`
}

type CPUBounds struct {
	MinMilli int64 `json:"minMilli"`
	MaxMilli int64 `json:"maxMilli"`
}

// ReviewCPU narrows an existing request range without exceeding a reservation
// already running on this Pod. It cannot guarantee that capacity stays free
// after a decrease. Never put the current value outside the proposed bounds:
// a final controller clamp can override both direction and step size.
func ReviewCPU(in CPUInput) CPUReview {
	r := CPUReview{Samples: len(in.Samples)}
	floor := max(in.Min, in.Baseline)
	switch {
	case !in.Exclusive:
		r.Reason = "Check who controls this CPU request. Rule out competing scalers and request-based horizontal targets."
	case !in.ConfirmedIncrease || in.RestartRequired:
		r.Reason = "Confirm a CPU request increase in the same running container without a restart."
	case in.OOM:
		r.Reason = "Investigate the out-of-memory termination before tuning CPU scaling."
	case !in.OOMHistoryComplete:
		r.Reason = "Restore continuous out-of-memory monitoring for this observation window."
	case in.Limit <= 0:
		r.Reason = "This review requires an observed running CPU limit. If this container has no limit, review its request manually."
	case in.Baseline <= 0 || in.Min < 0 || in.Max < 0 || in.Applied <= floor || in.Allocated != in.Applied || in.Limit < in.Applied || in.Applied > 1<<53-1 || (in.Max != 0 && in.Max < in.Applied):
		r.Reason = "Verify the template floor, running CPU limit and allocation. The range must fit the current reservation."
	case in.TargetPercent < 1 || in.TargetPercent >= in.ScaleUpPercent || in.ScaleUpPercent > 100:
		r.Reason = "Check the live CPU target and increase threshold. The target must leave headroom."
	default:
		r.Reason = r.pressure(in, floor)
	}
	return r
}

func (r *CPUReview) pressure(in CPUInput, floor int64) string {
	const second = int64(time.Second / time.Millisecond)
	const missing = "Collect at least 15 minutes of fresh CPU readings from one container lifetime, with gaps of 90 seconds or less."
	if in.StartedAt <= 0 || len(in.Samples) < 2 {
		return missing
	}
	// A gap ends the observation window. Never bridge it with a peak or
	// a recovery from an earlier segment.
	start := 0
	for j := 1; j < len(in.Samples); j++ {
		if in.Samples[j].Timestamp <= in.Samples[j-1].Timestamp {
			return missing
		}
		if in.Samples[j].Timestamp-in.Samples[j-1].Timestamp > 90*second {
			start = j
		}
	}
	// A gap cannot erase evidence against lowering a cap. Older readings
	// can veto the review, but cannot supply a missing peak or recovery.
	expected := float64(in.Applied) * float64(in.TargetPercent) / 100
	for _, s := range in.Samples[:start] {
		if s.Timestamp <= in.StartedAt || s.Value < 0 || math.IsNaN(s.Value) {
			return missing
		}
		if s.Value >= float64(in.Applied) || s.Value > expected*1.1 {
			return "Earlier CPU demand exceeded the target range. Investigate it before narrowing the cap."
		}
	}
	in.Samples = in.Samples[start:]
	r.Samples = len(in.Samples)
	r.FirstAt = in.Samples[0].Timestamp
	trigger := float64(floor) * float64(in.ScaleUpPercent) / 100
	var high, low int64
	sustained := false
	var peak, episode, smallest float64
	for _, s := range in.Samples {
		if s.Timestamp <= in.StartedAt || s.Timestamp > in.At || s.Value < 0 || math.IsNaN(s.Value) || math.IsInf(s.Value, 0) || s.Value >= math.MaxInt64 {
			return missing
		}
		if r.LastAt != 0 {
			r.MaxGapMS = max(r.MaxGapMS, s.Timestamp-r.LastAt)
		}
		r.LastAt = s.Timestamp
		peak = max(peak, s.Value)
		switch {
		case s.Value >= trigger:
			low = 0
			if high == 0 {
				high = s.Timestamp
			}
			episode = max(episode, s.Value)
			sustained = sustained || s.Timestamp-high >= 45*second
		case s.Value <= trigger/2:
			if low == 0 {
				low = s.Timestamp
			}
			// Count only completed episodes with sustained pressure and recovery.
			// Isolated readings cannot distinguish a spike from recurring demand.
			if sustained && r.LastAt-low >= 45*second {
				if smallest == 0 || episode < smallest {
					smallest = episode
				}
				r.Episodes++
				sustained = false
				high, episode = 0, 0
			}
		default:
			low = 0
		}
		if !sustained && s.Value < trigger {
			high, episode = 0, 0
		}
	}
	r.PeakMilli = int64(math.Ceil(peak))
	if r.LastAt-r.FirstAt < 900*second || in.At-r.LastAt > 120*second {
		return missing
	}
	if r.Episodes < 3 || smallest < peak*.8 {
		return "Look for three similar sustained peaks separated by recovery. Isolated bursts or sustained growth need investigation."
	}
	if peak >= float64(in.Applied) || peak < expected*.9 || peak > expected*1.1 {
		return "The sampled peak and the running request do not agree at the current utilization target. Check for missed bursts or insufficient headroom."
	}
	if in.Max == in.Applied && in.Min == floor {
		return "The current bounds already match the observed range. Verify the next increase on the running Pod."
	}
	r.Bounds = &CPUBounds{MinMilli: floor, MaxMilli: in.Applied}
	return "Repeated peaks returned to low usage. Keep the template or stricter policy floor and cap the trial at the verified running reservation."
}
