package scaling

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// A zero-worker Deployment has a current ReplicaSet even when its Pod list is empty.
func TestCollectorOwnershipAndFaults(t *testing.T) {
	const ns = "insights-step2"
	const owner = "worker"
	const version = "v2.27.4-8"
	now := time.Unix(1700000000, 0).UTC()
	for _, tc := range []struct{ name, want string }{
		{"tag with digest", ""}, {"mixed builds", "Verify the installed KEDA version"},
		{"missing label", "Verify the installed KEDA version"}, {"digest only", "Verify the installed KEDA version"},
		{"missing both", "Verify the installed KEDA version"}, {"other registry", "Verify the installed KEDA version"},
		{"copied label", "Verify the installed KEDA version"}, {"distinct label", ""},
		{"operator rollout", "Verify the installed KEDA version"}, {"moving tag", "Verify the installed KEDA version"},
		{"healthy", ""}, {"list mode", ""}, {"previous list", "Generated settings differ from the owner"}, {"denied", "Raw trigger read is denied"}, {"stale", "Raw trigger reading is stale or invalid"},
		{"scaler error", "Trigger reports scaler errors"}, {"fallback", "Controller is unhealthy, paused or in fallback"},
		{"standalone", "Missing or competing autoscaler owner"}, {"second writer", "Missing or competing autoscaler owner"}, {"another owner", "Multiple ScaledObjects target this workload"},
		{"KPA", "Verify the KPA version and effective defaults"}, {"class switch", "Requested and generated controller classes differ"}, {"canary", "Overlapping rollout or terminating Pods"},
		{"pending pod", ""}, {"running pod missing readiness", "Pod readiness is changing"},
		{"target deleted", "Workload target is missing or unreadable"}, {"partial inventory", "Controller inventory is incomplete"},
		{"stale owner", "ScaledObject changed during observation"}, {"multi-trigger error", triggerErrorIssue}, {"partial trigger error", triggerErrorIssue},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var so object
			so.Metadata = meta{Name: owner, Namespace: ns, UID: "so", Generation: 1}
			if tc.name == "class switch" {
				so.Metadata.Annotations = map[string]string{"autoscaling.kedify.io/class": "kpa"}
			}
			so.Spec.ScaleTargetRef = ref{Name: "worker"}
			so.Spec.Triggers = []trigger{{Type: "redis", Metadata: map[string]string{"listName": "items", "listLength": "2", "activationListLength": "1"}}}
			if tc.name == "previous list" {
				so.Spec.Triggers[0].Metadata["listName"] = "new-list"
			}
			so.Status.HpaName = "keda-hpa-worker"
			so.Status.ExternalMetricNames = []string{"s0-redis-items"}
			so.Status.Conditions = []condition{{Type: "Ready", Status: "True"}, {Type: "Active", Status: "False"}, {Type: "Fallback", Status: "False"}, {Type: "Paused", Status: "False"}}
			if tc.name == "fallback" {
				so.Status.Conditions[2].Status = "True"
			}
			if tc.name == "scaler error" {
				if err := json.Unmarshal([]byte(`{"status":{"health":{"s0-redis-items":{"status":"Failing","numberOfFailures":2}}}}`), &so); err != nil {
					t.Fatal(err)
				}
			}
			var h controller
			h.Metadata = meta{Name: so.Status.HpaName, UID: "hpa", OwnerReferences: []ownerRef{{APIVersion: "keda.sh/v1alpha1", Kind: "ScaledObject", Name: owner, UID: "so", Controller: true}}, Labels: map[string]string{"app.kubernetes.io/managed-by": "keda-operator", "app.kubernetes.io/version": version}}
			h.Spec.ScaleTargetRef = ref{APIVersion: "apps/v1", Kind: "Deployment", Name: owner}
			const repo = "ghcr.io/kedify/keda-operator"
			image := repo + ":" + version
			ready := "1"
			switch tc.name {
			case "tag with digest":
				image += "@sha256:" + strings.Repeat("a", 64)
			case "mixed builds":
				image = repo + ":v2.18.2-2"
			case "missing label":
				delete(h.Metadata.Labels, "app.kubernetes.io/version")
			case "digest only", "missing both":
				image = repo + "@sha256:" + strings.Repeat("a", 64)
				if tc.name == "missing both" {
					delete(h.Metadata.Labels, "app.kubernetes.io/version")
				}
			case "other registry":
				image = "example.invalid/keda-operator:" + version
			case "operator rollout":
				ready = "0"
			case "copied label":
				so.Metadata.Labels = map[string]string{"app.kubernetes.io/version": version}
			case "distinct label":
				so.Metadata.Labels = map[string]string{"app.kubernetes.io/version": "workload-build"}
				so.Metadata.Annotations = map[string]string{"scaledobject.keda.sh/hpa-excluded-labels": "app.kubernetes.io/version"}
			case "moving tag":
				image = repo + ":main"
				h.Metadata.Labels["app.kubernetes.io/version"] = "main"
			}
			h.Spec.MinReplicas = pointer(1)
			h.Spec.MaxReplicas = pointer(100)
			if err := json.Unmarshal([]byte(`[{"type":"External","external":{"metric":{"name":"s0-redis-items","selector":{"matchLabels":{"scaledobject.keda.sh/name":"worker"}}},"target":{"type":"AverageValue","averageValue":"2"}}}]`), &h.Spec.Metrics); err != nil {
				t.Fatal(err)
			}
			h.Status.Conditions = []condition{{Type: "AbleToScale", Status: "True"}, {Type: "ScalingActive", Status: "False", Reason: "ScalingDisabled"}}
			if tc.want == triggerErrorIssue {
				pair, generated := driverPair(t)
				so.Spec.Triggers = pair.Spec.Triggers
				so.Status.ExternalMetricNames = pair.Status.ExternalMetricNames
				so.Status.ResourceMetricNames = pair.Status.ResourceMetricNames
				so.Status.TriggersTypes = pair.Status.TriggersTypes
				so.Status.Conditions[0] = condition{Type: "Ready", Status: "False", Reason: "TriggerError"}
				if tc.name == "partial trigger error" {
					so.Status.Conditions[0] = condition{Type: "Ready", Status: "Unknown", Reason: "PartialTriggerError"}
				}
				h.Spec.Metrics, h.Status = generated.Spec.Metrics, generated.Status
			}
			if tc.name == "standalone" {
				h.Metadata.OwnerReferences = nil
			}
			read := func(_ context.Context, p string, out any) error {
				var data any
				switch {
				case strings.Contains(p, "scaledobjects?"):
					xs := []object{so}
					if tc.name == "another owner" {
						other := so
						other.Metadata.UID = "other"
						other.Metadata.Name = "second"
						xs = append(xs, other)
					}
					data = list[object]{Items: xs}
				case strings.Contains(p, "horizontalpodautoscalers?"):
					xs := []controller{h}
					if tc.name == "second writer" {
						xs = append(xs, h)
					}
					if tc.name == "KPA" {
						xs = nil
					}
					data = list[controller]{Items: xs}
				case strings.Contains(p, "kedifypodautoscalers?"):
					if tc.name == "partial inventory" {
						return ErrForbidden
					}
					if tc.name != "KPA" {
						return ErrNotFound
					}
					data = list[controller]{Items: []controller{h}}
				case p == kpaAPI:
					return ErrForbidden
				case strings.HasSuffix(p, "deployments/keda-operator"):
					return json.Unmarshal([]byte(`{"metadata":{"uid":"operator","generation":1},"spec":{"template":{"spec":{"containers":[{"name":"keda-operator","image":"`+image+`"}]}}},"status":{"observedGeneration":1,"replicas":1,"readyReplicas":`+ready+`,"updatedReplicas":1}}`), out)
				case strings.HasSuffix(p, "deployments/worker"):
					if tc.name == "target deleted" {
						return ErrNotFound
					}
					if tc.name == "pending pod" || tc.name == "running pod missing readiness" {
						return json.Unmarshal([]byte(`{"metadata":{"uid":"deploy","generation":1,"annotations":{"deployment.kubernetes.io/revision":"4"}},"spec":{"replicas":1,"selector":{"matchLabels":{"app":"worker"}}},"status":{"observedGeneration":1,"replicas":1,"updatedReplicas":1}}`), out)
					}
					return json.Unmarshal([]byte(`{"metadata":{"uid":"deploy","generation":1,"annotations":{"deployment.kubernetes.io/revision":"4"}},"spec":{"replicas":0,"selector":{"matchLabels":{"app":"worker"}}},"status":{"observedGeneration":1}}`), out)
				case strings.Contains(p, "replicasets?"):
					return json.Unmarshal([]byte(`{"items":[{"metadata":{"uid":"rs","annotations":{"deployment.kubernetes.io/revision":"4"},"ownerReferences":[{"apiVersion":"apps/v1","kind":"Deployment","name":"worker","uid":"deploy","controller":true}]}}]}`), out)
				case strings.Contains(p, "pods?"):
					if tc.name == "canary" {
						return json.Unmarshal([]byte(`{"items":[{"metadata":{"ownerReferences":[{"apiVersion":"apps/v1","kind":"ReplicaSet","name":"canary","uid":"other","controller":true}]}}]}`), out)
					}
					if tc.name == "pending pod" || tc.name == "running pod missing readiness" {
						var pod member
						pod.Metadata.OwnerReferences = []ownerRef{{APIVersion: "apps/v1", Kind: "ReplicaSet", Name: "worker", UID: "rs", Controller: true}}
						pod.Status.Phase = "Pending"
						if tc.name == "running pod missing readiness" {
							pod.Status.Phase = "Running"
						}
						data = list[member]{Items: []member{pod}}
						break
					}
					data = list[member]{}
				case strings.Contains(p, "external.metrics.k8s.io"):
					if tc.name == "denied" {
						return ErrForbidden
					}
					at := now
					if tc.name == "stale" {
						at = now.Add(-3 * time.Minute)
					}
					data = map[string]any{"items": []any{map[string]any{"metricName": "s0-redis-items", "timestamp": at, "value": "0"}}}
				case strings.HasSuffix(p, "scaledobjects/worker"):
					if tc.name == "stale owner" {
						so.Metadata.Generation++
					}
					data = so
				default:
					t.Fatalf("unexpected API read %s", p)
				}
				b, err := json.Marshal(data)
				if err != nil {
					return err
				}
				return json.Unmarshal(b, out)
			}
			name := owner
			if tc.name == "list mode" {
				name = ""
			}
			snaps, err := Collect(t.Context(), read, ns, name, "keda", func() time.Time { return now })
			if err != nil || len(snaps) != 1 || snaps[0].Sample.Issue != tc.want {
				t.Fatalf("got %+v, %v", snaps, err)
			}
			if tc.want == "Verify the installed KEDA version" && (snaps[0].Config.OperatorUID != "" || snaps[0].Config.TargetUID != "") {
				t.Fatal("unverified operator identity leaked into evidence")
			}
			if tc.want == triggerErrorIssue {
				s := snaps[0]
				if s.Config.Driver == nil || len(s.Config.Driver.Signals) != 2 || s.Sample.DriverSelection != 0 || s.Sample.DriverReadings != nil {
					t.Fatalf("unhealthy owner leaked a valid-looking last calculation: %+v", s)
				}
			}
			if tc.want == "" {
				s := snaps[0]
				if !s.Config.ReactiveActivation || !s.Config.Mapped || s.Config.Min != 0 || s.Config.Max != 100 || s.Config.CooldownSeconds != 300 || s.Config.ScaleDownSeconds != nil || s.Sample.Raw == nil || *s.Sample.Raw != 0 || s.Sample.Average != nil {
					t.Fatalf("default or metric semantics: %+v", s)
				}
			}
		})
	}
}
