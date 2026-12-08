package scaling

import (
	"context"
	"testing"
	"time"

	core "k8s.io/api/core/v1"
	discovery "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestHTTPInventoryReadBudget(t *testing.T) {
	now := time.Unix(1000, 0)
	labels := map[string]string{"app.kubernetes.io/component": "interceptor", "app.kubernetes.io/name": "http-add-on"}
	svc := core.Service{
		ObjectMeta: metav1.ObjectMeta{Name: trafficService, Namespace: "keda", UID: "svc"},
		Spec:       core.ServiceSpec{Selector: labels},
	}
	pod := core.Pod{ObjectMeta: metav1.ObjectMeta{Name: "receiver", Namespace: "keda", UID: "receiver", Labels: labels}}
	pod.Spec.Containers = []core.Container{{Name: "receiver", Ports: []core.ContainerPort{{Name: "admin", ContainerPort: 9090, Protocol: core.ProtocolTCP}}}}
	pod.Status = core.PodStatus{
		Phase: core.PodRunning, PodIP: "10.1.0.2",
		ContainerStatuses: []core.ContainerStatus{{Name: "receiver", Ready: true, State: core.ContainerState{
			Running: &core.ContainerStateRunning{StartedAt: metav1.NewTime(now.Add(-2 * time.Minute))},
		}}},
	}
	slice := discovery.EndpointSlice{
		ObjectMeta: metav1.ObjectMeta{
			Name: "slice", UID: "slice", ResourceVersion: "5", Namespace: "keda",
			Labels:          map[string]string{discovery.LabelServiceName: trafficService, discovery.LabelManagedBy: "endpointslice-controller.k8s.io"},
			OwnerReferences: []metav1.OwnerReference{*metav1.NewControllerRef(&svc, core.SchemeGroupVersion.WithKind("Service"))},
		},
		Endpoints: []discovery.Endpoint{{
			TargetRef:  &core.ObjectReference{Kind: "Pod", Namespace: "keda", UID: "receiver"},
			Conditions: discovery.EndpointConditions{Ready: pointer(true)}, Addresses: []string{"10.1.0.2"},
		}},
	}
	for _, tc := range []struct {
		name     string
		live     int
		verified bool
	}{
		{"two candidates", 1, true}, {"optional limit absent", 1, true}, {"restricted", 4, true}, {"below cap", 0, false}, {"unknown fleet", 0, false}, {"restarted", 0, false}, {"older producer", 0, false}, {"missing gateway", 0, false}, {"unapproved", 0, false}, {"different demand", 0, false}, {"slice changed", 1, false}, {"restricted hold", 3, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := controllerSample(1000, true, 1, 2, 2)
			s.Current, s.CeilingReading = pointer(2), pointer(int64(5000))
			s.CeilingLimitedSince, s.CeilingTargetVersion = 1, 1
			s.Limit, s.LimitCurrent = "TooManyReplicas", true
			c := Config{Namespace: "ns", Owner: "a", OwnerUID: "owner", Max: 2, MaxSafeReplicas: 4, TriggerCount: 1, CeilingMetric: &CeilingMetric{HTTPScaler: "kedify-http", HTTPMetric: "concurrency", Target: 3000, Kind: externalAverage}}
			switch tc.name {
			case "below cap", "restricted hold":
				s.LimitCurrent = false
			case "unknown fleet":
				c.CeilingMetric.HTTPScaler = "kedify-envoy-http"
			case "optional limit absent":
				c.MaxSafeReplicas = 0
			case "unapproved":
				c.MaxSafeReplicas = 2
			}
			batch := []Snapshot{{Config: c, Sample: s}, {Config: c, Sample: s}}
			batch[1].Config.Owner = "b"
			read := func(_ context.Context, _ string, out any) error {
				switch o := out.(type) {
				case *core.Service:
					*o = svc
				case *core.PodList:
					o.Items = []core.Pod{pod}
				case *discovery.EndpointSliceList:
					o.Items = []discovery.EndpointSlice{slice}
				default:
					t.Fatalf("unexpected %T", out)
				}
				return nil
			}
			calls := 0
			live := func(ctx context.Context, path string, out any) error {
				calls++
				err := read(ctx, path, out)
				if tc.name == "slice changed" {
					out.(*discovery.EndpointSliceList).Items[0].ResourceVersion = "6"
				}
				return err
			}
			inventory := read
			if tc.name == "restricted" || tc.name == "restricted hold" {
				inventory = live
			}
			fetch := func(_ context.Context, _ HTTPPod, _ string, out any) error {
				resp := out.(*httpResponse)
				resp.Version = 1
				resp.StartedAt = now.Add(-2 * time.Minute).UnixMilli()
				if tc.name == "restarted" {
					resp.StartedAt = now.UnixMilli()
				}
				if tc.name == "older producer" {
					resp.StartedAt = 0
				}
				resp.Pod = pod.Name
				resp.At = now.UnixMilli()
				for _, o := range batch {
					row := httpRow{Key: "ns/" + o.Config.Owner, Mode: "concurrency", Target: 3, OwnerUID: "owner", UID: o.Config.Owner, Generation: 1, Rate: pointer(2.0), InFlight: pointer(10), WindowMS: 60000, BucketMS: 1000, ExternalAt: resp.At, Gateways: &gatewayProof{Expected: []string{"g"}, Reported: map[string]string{"g": "stream"}}}
					if tc.name == "missing gateway" {
						row.Gateways = nil
					}
					if tc.name == "different demand" {
						row.InFlight = pointer(4)
					}
					resp.Rows = append(resp.Rows, row)
				}
				return nil
			}
			new(HTTPSampler).CollectWithInventory(t.Context(), inventory, live, fetch, "keda", batch, func() time.Time { return now })
			for _, o := range batch {
				d := o.Sample.HTTPDemand
				if calls != tc.live || !d.measured() || d.Verified != tc.verified {
					t.Fatalf("reads=%d demand=%+v", calls, d)
				}
			}
		})
	}
}

func TestUnannotatedIdleHTTPDoesNoIO(t *testing.T) {
	unexpected := func(context.Context, string, any) error { t.Fatal("unexpected Kubernetes read"); return nil }
	fetch := func(context.Context, HTTPPod, string, any) error { t.Fatal("unexpected interceptor read"); return nil }
	snapshots := []Snapshot{{Config: Config{TriggerCount: 1, CeilingMetric: &CeilingMetric{HTTPScaler: "kedify-http"}}}}
	new(HTTPSampler).CollectWithInventory(t.Context(), unexpected, unexpected, fetch, "keda", snapshots, time.Now)
}
