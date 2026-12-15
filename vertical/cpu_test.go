// Copyright Kedify Inc.
// SPDX-License-Identifier: LicenseRef-Kedify-Commercial-1.0 AND LicenseRef-Kedify-Public-Source-1.0

package vertical

import (
	"testing"

	"github.com/kedify/recommender/analysis"
)

func cycles() CPUInput {
	in := CPUInput{At: 1_800_000_000_000, Baseline: 20, Applied: 80, Allocated: 80, Limit: 150, TargetPercent: 50, ScaleUpPercent: 85, Exclusive: true, ConfirmedIncrease: true, OOMHistoryComplete: true}
	in.StartedAt = in.At - 3600000
	for i := range 19 {
		in.Samples = append(in.Samples, analysis.Sample{Timestamp: in.At - int64(18-i)*60000, Value: []float64{1, 1, 39, 40, 2, 1}[i%6]})
	}
	return in
}

func TestReviewCPU(t *testing.T) {
	in := cycles()
	r := ReviewCPU(in)
	if r.Bounds == nil || *r.Bounds != (CPUBounds{20, 80}) || r.Episodes != 3 || r.PeakMilli != 40 || r.MaxGapMS != 60000 {
		t.Fatal(r)
	}
	in.Min = 25
	if r := ReviewCPU(in); r.Bounds == nil || r.Bounds.MinMilli != 25 {
		t.Fatal(r)
	}
	for name, change := range map[string]func(*CPUInput){
		"unsupported":                 func(i *CPUInput) { i.RestartRequired = true },
		"pending":                     func(i *CPUInput) { i.ConfirmedIncrease = false },
		"competing control":           func(i *CPUInput) { i.Exclusive = false },
		"OOM":                         func(i *CPUInput) { i.OOM = true },
		"missing OOM":                 func(i *CPUInput) { i.OOMHistoryComplete = false },
		"absent or unknown CPU limit": func(i *CPUInput) { i.Limit = 0 },
		"limit below running request": func(i *CPUInput) { i.Limit = 79 },
		"missing allocation":          func(i *CPUInput) { i.Allocated = 0 },
		"no headroom":                 func(i *CPUInput) { i.Applied, i.Allocated = 40, 40 },
		"target mismatch":             func(i *CPUInput) { i.TargetPercent = 70 },
		"already set":                 func(i *CPUInput) { i.Min, i.Max = 20, 80 },
		"different lifetime":          func(i *CPUInput) { i.StartedAt = i.Samples[1].Timestamp },
		"stale":                       func(i *CPUInput) { i.At += 120001 },
		"gap":                         func(i *CPUInput) { i.Samples[7].Timestamp += 30001 },
		"duplicate":                   func(i *CPUInput) { i.Samples[1] = i.Samples[0] },
		"outlier":                     func(i *CPUInput) { i.Samples[2].Value = 75 },
		"short spikes": func(i *CPUInput) {
			for j := range i.Samples {
				if j%6 == 2 {
					i.Samples[j].Value = 1
				}
			}
		},
		"growth": func(i *CPUInput) {
			for j := range i.Samples {
				i.Samples[j].Value = float64(j*2 + 4)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			v := cycles()
			change(&v)
			if r := ReviewCPU(v); r.Bounds != nil || r.Reason == "" {
				t.Fatal(r)
			}
		})
	}
}

func TestAppliedIncreaseAloneDoesNotEstablishPressure(t *testing.T) {
	in := cycles()
	in.Baseline, in.Applied, in.Allocated = 1, 4, 4
	in.Samples = in.Samples[:1]
	in.Samples[0].Value = 2
	if r := ReviewCPU(in); r.Bounds != nil || r.Reason == "" {
		t.Fatal(r)
	}
}

func TestPressureUsesLiveTriggerAndLatestContinuousWindow(t *testing.T) {
	in := cycles()
	in.Applied, in.Allocated = 36, 36
	for j := range in.Samples {
		if in.Samples[j].Value > 10 {
			in.Samples[j].Value = 18
		}
	}
	first := in.Samples[0].Timestamp
	in.Samples = append([]analysis.Sample{{Timestamp: first - 180000, Value: 100}}, in.Samples...)
	if r := ReviewCPU(in); r.Bounds != nil {
		t.Fatal("gap hid a peak above the cap", r)
	}
	in.Samples[0].Value = 1
	r := ReviewCPU(in)
	if r.Bounds == nil || r.FirstAt != first || r.PeakMilli != 18 || r.Samples != 19 || r.Episodes != 3 {
		t.Fatal(r)
	}
	in.ScaleUpPercent = 95
	if r := ReviewCPU(in); r.Bounds != nil || r.Episodes != 0 {
		t.Fatal(r)
	}
}
