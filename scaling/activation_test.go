package scaling

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
)

func observedQueue() Input {
	c := Config{Mapped: true, Namespace: "insights-step2", Owner: "queue", OwnerUID: "owner", OperatorUID: "operator", ReplicaSetUID: "rs", Generation: 1, Target: "workers", TargetUID: "deployment", Release: "1", Controller: "keda-hpa-queue", ControllerGeneration: 1, ControllerAPIVersion: "autoscaling/v2", ControllerUID: "hpa", ControllerKind: "HorizontalPodAutoscaler", Version: "v2.21.0-3", Metric: "s0-redis-items", TargetItems: 2, ActivationItems: 1, Min: 0, Max: 2, PollSeconds: 5, CooldownSeconds: 30}
	in := Input{Config: c}
	var at int64 = 1700000000000
	var lastActive int64
	add := func(raw float64, ready int, active bool) {
		at += 5000
		if active {
			lastActive = at
		}
		in.Samples = append(in.Samples, Sample{At: at, ReadStart: at, RawAt: at, Raw: pointer(raw), Active: pointer(active), Desired: pointer(ready), Pods: pointer(ready), Ready: pointer(ready), LastActive: lastActive})
	}
	for range 2 {
		add(0, 0, false)
		for range 11 {
			add(1, 0, false)
		}
		add(4, 0, false)
		add(3, 1, true)
		add(0, 1, false)
	}
	return in
}
func decision(in Input) Result { return Evaluate(in, time.UnixMilli(in.Samples[len(in.Samples)-1].At)) }
func TestMeasuredQueue(t *testing.T) {
	in := observedQueue()
	r := decision(in)
	if r.Proposed == nil || *r.Proposed != 0 || r.Episodes != 2 || r.WaitLowerBoundSeconds != 46 || r.WakeUpperBoundSeconds != 12 || r.Field != ActivationField {
		t.Fatalf("unexpected decision: %+v", r)
	}
	chart := observedQueue()
	chart.Config.Version = "v2.21.2-0"
	if result := decision(chart); result.Proposed == nil || *result.Proposed != 0 || result.Episodes != r.Episodes {
		t.Fatalf("unexpected chart decision: %+v", result)
	}
	tests := map[string]func(*Input){
		"standalone":           func(in *Input) { in.Config.OwnerUID = "" },
		"unconfirmed operator": func(in *Input) { in.Config.OperatorUID = "" },
		"unverified version":   func(in *Input) { in.Config.Version = "2.20" },
		"KPA":                  func(in *Input) { in.Config.ControllerKind = "KedifyPodAutoscaler" },
		"unknown denominator":  func(in *Input) { in.Config.Mapped = false },
		"healthy default":      func(in *Input) { in.Config.ActivationItems = 0 },
		"one episode":          func(in *Input) { in.Samples = in.Samples[:15] },
		"per-replica only": func(in *Input) {
			for i := range in.Samples {
				in.Samples[i].Average = in.Samples[i].Raw
				in.Samples[i].Raw = nil
			}
		},
		"acquisition gap": func(in *Input) {
			for i := range in.Samples {
				in.Samples[i].ReadStart = in.Samples[i].At - 30000
			}
		},
		"missing controller state": func(in *Input) { in.Samples[len(in.Samples)-1].ControllerIssue = "missing" },
		"missing pods":             func(in *Input) { in.Samples[len(in.Samples)-1].Pods = nil },
		"stale source":             func(in *Input) { in.Samples[len(in.Samples)-1].RawAt -= 100000 },
		"future source":            func(in *Input) { in.Samples[len(in.Samples)-1].RawAt += 5000 },
		"repeated source":          func(in *Input) { last := len(in.Samples) - 1; in.Samples[last].RawAt = in.Samples[last-1].RawAt },
		"long coverage gap": func(in *Input) {
			for i := 5; i < len(in.Samples); i++ {
				in.Samples[i].At += 60000
				in.Samples[i].RawAt += 60000
			}
		},
		"scaler failed": func(in *Input) { in.Samples[len(in.Samples)-1].Issue = "Trigger reports scaler errors" },
		"controller never activated": func(in *Input) {
			for i := range in.Samples {
				in.Samples[i].LastActive = 0
			}
		},
		"other consumer drained alone": func(in *Input) {
			for i := range in.Samples {
				in.Samples[i].Ready = pointer(0)
			}
		},
		"no threshold crossing": func(in *Input) {
			for i := range in.Samples {
				if *in.Samples[i].Raw > 1 {
					in.Samples[i].Raw = pointer(1.)
				}
			}
		},
		"saturation only": func(in *Input) {
			in.Samples = in.Samples[:1]
			in.Samples[0].Desired = pointer(2)
			in.Samples[0].Pods = pointer(2)
			in.Samples[0].Ready = pointer(2)
		},
	}
	for name, change := range tests {
		t.Run(name, func(t *testing.T) {
			in := observedQueue()
			change(&in)
			if got := decision(in); got.Proposed != nil || got.Reason == "" || got.Next == "" {
				t.Fatalf("expected explained hold: %+v", got)
			}
		})
	}
	if r := Evaluate(in, time.UnixMilli(r.To).Add(Freshness+time.Second)); r.Proposed != nil || !strings.Contains(r.Reason, "stale") {
		t.Fatal(r.Reason)
	}
}
func TestGeneratedHPAWithoutGeneration(t *testing.T) {
	in := observedQueue()
	in.Config.ControllerGeneration = 0
	if r := decision(in); r.Proposed == nil {
		t.Fatal(r.Reason)
	}
	in.Config.Generation = 0
	if r := decision(in); r.Proposed != nil {
		t.Fatal("missing ScaledObject generation accepted")
	}
}

func TestNativeHistory(t *testing.T) {
	in := observedQueue()
	var rows []Reading
	for _, s := range in.Samples {
		rows = append(rows, Readings(Snapshot{in.Config, s})...)
	}
	got, err := Histories(rows)
	if err != nil || len(got) != 1 || !reflect.DeepEqual(got[0], in) {
		t.Fatalf("round trip: %v", err)
	}
	if _, err := Histories(append(rows, rows[0])); err == nil {
		t.Fatal("duplicate observation accepted")
	}
	cfg := in.Config
	cfg.ReplicaSetUID = "new-rs"
	next := in.Samples[0]
	next.At = in.Samples[len(in.Samples)-1].At + 5000
	got, err = Histories(append(rows, Readings(Snapshot{cfg, next})...))
	if err != nil || len(got[0].Samples) != 1 {
		t.Fatal("history crossed rollout", err)
	}
}
func TestCPUImpact(t *testing.T) {
	req := map[string]float64{"worker": 200, "sidecar": 100}
	for _, tc := range []struct {
		metric, target, container string
		ok                        bool
		before, after             float64
	}{
		{"Resource", "Utilization", "", true, 150, 100}, {"ContainerResource", "Utilization", "worker", true, 100, 50},
		{"ContainerResource", "Utilization", "sidecar", false, 0, 0}, {"External", "AverageValue", "", false, 0, 0}, {"Resource", "AverageValue", "", false, 0, 0}, {"External", "Value", "", false, 0, 0},
	} {
		got, ok := UtilizationImpact(tc.metric, tc.target, tc.container, "worker", 50, req, 100)
		if ok != tc.ok || got.Before != tc.before || got.After != tc.after {
			t.Errorf("%+v => %+v %v", tc, got, ok)
		}
	}
	req["sidecar"] = 0
	if _, ok := UtilizationImpact("Resource", "Utilization", "", "worker", 50, req, 100); ok {
		t.Fatal("missing sidecar request accepted")
	}
}
func TestOnlyScaledObjectSeeds(t *testing.T) {
	var paths []string
	snaps, err := Collect(context.Background(), func(_ context.Context, path string, out any) error {
		paths = append(paths, path)
		if strings.Contains(path, "scaledobjects?") {
			owner := object{Metadata: meta{Name: "worker", Namespace: "insights-step2", UID: "owner"}}
			owner.Spec.ScaleTargetRef = ref{APIVersion: "batch/v1", Kind: "Job", Name: "batch"}
			out.(*list[object]).Items = []object{owner}
			return nil
		}
		if strings.Contains(path, "/jobs") || strings.Contains(path, "/pods") {
			return errors.New("unavailable")
		}
		return nil
	}, "insights-step2", "", "keda", time.Now)
	if err != nil || len(snaps) != 1 || snaps[0].Sample.ControllerIssue != "Target is deleted or unsupported" {
		t.Fatal(snaps, err)
	}
	for _, p := range paths {
		if strings.Contains(p, "scaledjob") || strings.Contains(p, "/jobs") || strings.Contains(p, "/pods") {
			t.Fatalf("job/Pod state used as demand: %s", p)
		}
	}
}
