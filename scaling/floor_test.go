package scaling

import (
	"strings"
	"testing"
	"time"
)

func TestMinimumChanges(t *testing.T) {
	cpu := genericInput()
	cpu.Config.Min = 3
	cpu.Config.CeilingMetric = &CeilingMetric{Kind: cpuUtilization, Name: "cpu", RequestMilliCPU: 100, Target: 80}
	for i := 0; i <= 30; i++ {
		s := controllerSample(int64(100+30*i), true, int64(100+30*i), 3, 3)
		s.Limit, s.LimitCurrent = "TooFewReplicas", true
		s.Current, s.CeilingReading = pointer(3), pointer(int64(22+(i%3)*6))
		s.CeilingTargetVersion, s.CeilingLimitedSince = 4, 55000
		cpu.Samples = append(cpu.Samples, s)
	}
	cases := []struct {
		name string
		edit func(*Input)
		want int
	}{
		{"lower floor", nil, 2},
		{"whole CPU rounding", func(in *Input) { in.Samples[11].CeilingReading = pointer(int64(53)) }, -1},
		{"unverified duration", func(in *Input) { in.Samples = in.Samples[1:] }, -1},
		{"lost metric", func(in *Input) { in.Samples[10].CeilingReading = nil }, -1},
		{"target replaced", func(in *Input) { in.Samples[8].CeilingTargetVersion++ }, -1},
		{"frozen readings", func(in *Input) {
			for i := range in.Samples {
				in.Samples[i].CeilingReading = pointer(int64(25))
			}
		}, -1},
		{"unmeasured trigger", func(in *Input) { in.Config.CeilingMetric = nil }, -1},
		{"idle override", func(in *Input) { in.Config.IdleReplicas = pointer(0) }, -1},
		{"configured limit", func(in *Input) { in.Config.MaxSafeReplicas = 1 }, -1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := cpu
			in.Samples = append([]Sample(nil), in.Samples...)
			if tc.edit != nil {
				tc.edit(&in)
			}
			f := Findings(in, time.UnixMilli(in.Samples[len(in.Samples)-1].At))
			if len(f) != 1 || f[0].Setting != ReplicaFloor {
				t.Fatal(f)
			}
			got := f[0]
			if tc.want < 0 {
				if got.Proposed != nil || got.Confidence != nil {
					t.Fatalf("proposal=%v confidence=%v reason=%s warning=%s", got.Proposed, got.Confidence, got.Reason, got.Warning)
				}
				return
			}
			if got.Proposed == nil || *got.Proposed != tc.want || got.Confidence == nil || got.Warning == "" || got.ConfidenceReason == "" {
				t.Fatalf("proposal=%v confidence=%v reason=%s warning=%s", got.Proposed, got.Confidence, got.Reason, got.Warning)
			}
		})
	}
	for _, tc := range []struct {
		name     string
		gaps     []int
		reactive bool
		want     bool
	}{
		{"irregular measured returns", []int{26, 48, 28}, true, true},
		{"cheaper majority cooldown", []int{26, 28, 54}, true, false},
		{"short comparable gaps", []int{26, 28, 28}, true, false},
		{"longer comparable returns", []int{26, 48, 28, 52}, true, true},
		{"two episodes", []int{26, 48}, true, false},
		{"schedule or query", []int{26, 48, 28}, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := cooldownHistory(tc.gaps)
			in.Config.ReactiveActivation = tc.reactive
			var rows []Reading
			for _, s := range in.Samples {
				rows = append(rows, Readings(Snapshot{Config: in.Config, Sample: s})...)
			}
			histories, err := Histories(rows)
			if err != nil || len(histories) != 1 {
				t.Fatal(err)
			}
			f := Findings(histories[0], time.UnixMilli(in.Samples[len(in.Samples)-1].At))
			var got *Result
			for i := range f {
				if f[i].Setting == ReplicaFloor {
					got = &f[i]
				}
			}
			if (got != nil) != tc.want {
				t.Fatal(f)
			}
			if got != nil && (got.Proposed == nil || *got.Proposed != 1 || got.Original == nil || *got.Original != 0 || got.Confidence == nil || *got.Confidence != 95*len(tc.gaps)/(len(tc.gaps)+1) || !strings.Contains(got.Warning, "idle") || strings.Contains(got.ConfidenceReason, "idle")) {
				t.Fatalf("proposal=%v confidence=%v reason=%s warning=%s", got.Proposed, got.Confidence, got.Reason, got.Warning)
			}
		})
	}
}
