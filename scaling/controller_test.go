package scaling

import (
	"testing"
	"time"
)

func genericInput() Input {
	return Input{Config: Config{ControllerEvidence: true, Namespace: "insights-step2", Owner: "worker", OwnerUID: "owner", Generation: 1, OperatorUID: "op", ControllerKind: "HorizontalPodAutoscaler", ControllerUID: "hpa", Version: "v2.21.0-3", TargetUID: "deployment", Release: "2", Min: 2, Max: 6, PollSeconds: 2, CooldownSeconds: 10, TriggerCount: 1}}
}
func controllerSample(at int64, active bool, last int64, desired, ready int) Sample {
	return Sample{At: at * 1000, ReadStart: at * 1000, Active: pointer(active), LastActive: last * 1000, Desired: pointer(desired), Pods: pointer(desired), Ready: pointer(ready), ControllerDesired: pointer(desired)}
}
func TestReplicaBoundNeedsExplicitLimit(t *testing.T) {
	for _, tc := range []struct {
		name, limit string
		min, ready  int
		want        string
	}{
		{"chart", "TooManyReplicas", 2, 6, ReplicaCeiling},
		{"unknown build", "TooManyReplicas", 2, 6, ControllerHealth},
		{"floor", "TooFewReplicas", 2, 2, ReplicaFloor}, {"idle floor", "TooFewReplicas", 2, 2, ""}, {"brief activity", "TooFewReplicas", 2, 2, ""}, {"cap", "TooManyReplicas", 2, 6, ReplicaCeiling}, {"stabilized ceiling", "TooManyReplicas", 2, 6, ""},
		{"default HPA one", "TooFewReplicas", 0, 1, ""}, {"at cap alone", "", 2, 6, ""}, {"pinned", "TooManyReplicas", 6, 6, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := genericInput()
			in.Config.Min = tc.min
			if tc.name == "chart" {
				in.Config.Version = "v2.21.2-0"
			}
			if tc.name == "unknown build" {
				in.Config.Version = "v2.21.2-1"
			}
			for i := 100; i <= 400; i += 30 {
				s := controllerSample(int64(i), true, int64(i), tc.ready, tc.ready)
				if tc.name == "idle floor" || tc.name == "brief activity" && i < 400 {
					s.Active = pointer(false)
				}
				s.Limit = tc.limit
				s.LimitCurrent = tc.name != "stabilized ceiling"
				in.Samples = append(in.Samples, s)
			}
			fs := Findings(in, time.Unix(400, 0))
			if tc.want == "" {
				if len(fs) != 0 {
					t.Fatal(fs)
				}
				return
			}
			if len(fs) != 1 || fs[0].Setting != tc.want || fs[0].Proposed != nil || tc.want != ControllerHealth && fs[0].Original == nil {
				t.Fatal(fs)
			}
		})
	}
}
func TestCooldownCleanupSeparateFromHPA(t *testing.T) {
	in := genericInput()
	in.Config.CooldownExplicit = true
	in.Samples = []Sample{controllerSample(100, true, 100, 2, 2)}
	fs := Findings(in, time.Unix(100, 0))
	if len(fs) != 1 || !fs[0].Remove || fs[0].Proposed != nil || fs[0].Field != "spec.cooldownPeriod" {
		t.Fatal(fs)
	}
	in.Config.IdleReplicas = pointer(0)
	if fs = Findings(in, time.Unix(100, 0)); len(fs) != 0 {
		t.Fatal(fs)
	}
}
func cooldownHistory(quiet []int) Input {
	in := genericInput()
	in.Config.Min = 0
	var now int64 = 100
	for _, gap := range quiet {
		anchor := now
		for i := 0; i <= gap+18; i += 2 {
			active := i == 0 || i >= gap
			desired, ready := 1, 1
			last := anchor
			if i >= 10 && i < gap {
				desired, ready = 0, 0
			}
			if i >= gap {
				last = anchor + int64(i)
				if i < gap+16 {
					ready = 0
				}
			}
			in.Samples = append(in.Samples, controllerSample(anchor+int64(i), active, last, desired, ready))
		}
		now = in.Samples[len(in.Samples)-1].At/1000 + 2
	}
	return in
}
func TestCooldownHoldoutAndTelemetry(t *testing.T) {
	for _, tc := range []struct {
		name    string
		gaps    []int
		edit    func(*Input)
		numeric bool
	}{
		{"confirmed", []int{26, 28, 28}, nil, true},
		{"fractional readiness delay", []int{26, 28, 28}, func(in *Input) {
			for i := range in.Samples {
				in.Samples[i].ReadStart -= 5500
			}
		}, true},
		{"long acquisition window", []int{26, 28, 28}, func(in *Input) {
			for i := range in.Samples {
				in.Samples[i].ReadStart -= 15000
			}
		}, false}, {"no holdout", []int{26, 28}, nil, false}, {"late held out return", []int{26, 28, 42}, nil, false},
		{"irregular training", []int{16, 30, 26}, nil, false},
		{"changed trigger", []int{26, 28, 28}, func(in *Input) { in.Config.TriggerCount = 2 }, false}, {"interrupted rollout", []int{26, 28, 28}, func(in *Input) { in.Samples[10].ControllerIssue = "Rollout or workload revision is unresolved" }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := cooldownHistory(tc.gaps)
			if tc.edit != nil {
				tc.edit(&in)
			}
			var rows []Reading
			for _, s := range in.Samples {
				rows = append(rows, Readings(Snapshot{Config: in.Config, Sample: s})...)
			}
			histories, err := Histories(rows)
			if err != nil || len(histories) != 1 {
				t.Fatal(err)
			}
			fs := Findings(histories[0], time.UnixMilli(in.Samples[len(in.Samples)-1].At))
			got := len(fs) == 1 && fs[0].Proposed != nil
			if got != tc.numeric {
				t.Fatalf("numeric %v findings %+v", got, fs)
			}
			wantMillis := int64(14000)
			if tc.name == "fractional readiness delay" {
				wantMillis = 8500
			}
			if got && (*fs[0].Proposed != 34 || fs[0].Episodes != 3 || fs[0].WaitLowerBoundMillis != wantMillis) {
				t.Fatal(fs[0])
			}
		})
	}
}

func TestQuickReturnAndCoverageGapInvalidateCooldown(t *testing.T) {
	for _, mode := range []string{"fast return", "collection gap"} {
		t.Run(mode, func(t *testing.T) {
			in := cooldownHistory([]int{26, 28, 28, 28})
			end := in.Samples[len(in.Samples)-1].At
			for i := range in.Samples {
				s := &in.Samples[i]
				if mode == "fast return" && s.At >= end-18000 && *s.Active {
					s.Ready = pointer(1)
				}
				if mode == "collection gap" && s.At >= end-56000 && s.At < end-52000 {
					s.ControllerIssue = "Controller inventory is incomplete"
				}
			}
			for _, f := range Findings(in, time.UnixMilli(end)) {
				if f.Proposed != nil {
					t.Fatalf("unjustified proposal after %s", mode)
				}
			}
		})
	}
}

func TestCooldownWithUnevenObservationIntervals(t *testing.T) {
	// Sample the same physical episodes every four or six seconds. The
	// observed upper bound can shift, but the holdout and sampling bounds still apply.
	for _, missing := range []bool{false, true} {
		in := cooldownHistory([]int{26, 28, 28, 28})
		var sampled []Sample
		for i, s := range in.Samples {
			if i%5 != 0 && i%5 != 2 && i != len(in.Samples)-1 {
				continue
			}
			s.ReadStart -= 250
			if missing {
				s.ReadStart = 0
			}
			sampled = append(sampled, s)
		}
		in.Samples = sampled
		fs := Findings(in, time.UnixMilli(sampled[len(sampled)-1].At))
		if missing {
			for _, f := range fs {
				if f.Proposed != nil {
					t.Fatal("missing acquisition times gave numeric advice")
				}
			}
			continue
		}
		if len(fs) != 1 || fs[0].Proposed == nil || *fs[0].Proposed < 32 || *fs[0].Proposed > 40 || fs[0].Episodes < 3 {
			for _, f := range fs {
				t.Log(f.Proposed, f.Episodes, f.Next)
			}
			t.Fatal("jittered cooldown")
		}
	}
}

func TestCoarseReturnsExplainMissingCooldownEvidence(t *testing.T) {
	in := genericInput()
	in.Config.Min = 0
	for i := range 6 {
		active := i%2 != 0
		pods := 0
		at := int64(100 + 30*i)
		if active {
			pods = 1
		}
		in.Samples = append(in.Samples, controllerSample(at, active, at, pods, pods))
	}
	fs := Findings(in, time.Unix(250, 0))
	if len(fs) != 1 || fs[0].Setting != Cooldown || fs[0].Episodes != 0 || fs[0].Proposed != nil || fs[0].Next == "" {
		t.Fatal(fs)
	}
}

func TestScoringOnlyForProposedEdits(t *testing.T) {
	for _, tc := range []struct {
		gaps []int
		want int
	}{
		{[]int{26, 28}, 0},
		{[]int{26, 28, 28}, 71},
		{[]int{26, 28, 28, 26}, 76},
	} {
		in := cooldownHistory(tc.gaps)
		fs := Findings(in, time.UnixMilli(in.Samples[len(in.Samples)-1].At))
		if len(fs) != 1 {
			t.Fatal(fs)
		}
		r := fs[0]
		if tc.want == 0 {
			if r.Confidence != nil || r.ConfidenceReason != "" {
				t.Fatal(r)
			}
		} else if r.Confidence == nil || *r.Confidence != tc.want || r.ConfidenceReason == "" {
			t.Fatal(r)
		}
	}
}
