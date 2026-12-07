package scaling

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	core "k8s.io/api/core/v1"
	discovery "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/util/validation"
)

const trafficService = "keda-add-ons-http-interceptor-proxy"
const maxInterceptors = 8

type HTTPPod struct {
	Name, IP string
	uid      string
	started  int64
}
type HTTPFetch func(ctx context.Context, pod HTTPPod, path string, out any) error

// HTTPSampler is owned by a serialized collection loop.
type HTTPSampler struct{ last time.Time }

// Collect performs one bounded batch for all eligible owners. Callers own
// the cadence. The fixed, installation-owned traffic Service defines coverage.
func (h *HTTPSampler) Collect(ctx context.Context, read Reader, fetch HTTPFetch, ns string, snapshots []Snapshot, now func() time.Time) {
	if h == nil || now().Sub(h.last) < 30*time.Second || len(validation.IsDNS1123Label(ns)) > 0 || len(snapshots) > MaxOwners {
		return
	}
	selected := map[string]*Snapshot{}
	query := url.Values{}
	for i := range snapshots {
		s := &snapshots[i]
		m := s.Config.CeilingMetric
		if m == nil || !isHTTPScaler(m.HTTPScaler) || s.Config.TriggerCount != 1 {
			continue
		}
		key := s.Config.Namespace + "/" + s.Config.Owner
		selected[key] = s
		query.Add("route", key)
		s.Sample.HTTPDemand = &HTTPDemand{At: s.Sample.At}
	}
	if len(selected) == 0 {
		return
	}
	h.last = now()
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	var svc core.Service
	prefix := "/api/v1/namespaces/" + ns
	if read(ctx, prefix+"/services/"+trafficService, &svc) != nil || svc.UID == "" || svc.Namespace != ns || svc.Name != trafficService || svc.DeletionTimestamp != nil || svc.Spec.PublishNotReadyAddresses || svc.Spec.Type == core.ServiceTypeExternalName || svc.Spec.Selector["app.kubernetes.io/component"] != "interceptor" || svc.Spec.Selector["app.kubernetes.io/name"] != "http-add-on" {
		return
	}
	slicePath := "/apis/discovery.k8s.io/v1/namespaces/" + ns + "/endpointslices?limit=9&labelSelector=" + url.QueryEscape(discovery.LabelServiceName+"="+trafficService)
	members := func() (map[string]string, bool) {
		var list discovery.EndpointSliceList
		if read(ctx, slicePath, &list) != nil || list.Continue != "" || len(list.Items) == 0 || len(list.Items) > maxInterceptors {
			return nil, false
		}
		ips := map[string]string{}
		for _, sl := range list.Items {
			owner := metav1.GetControllerOf(&sl)
			if sl.Namespace != ns || sl.Labels[discovery.LabelServiceName] != trafficService || sl.Labels[discovery.LabelManagedBy] != "endpointslice-controller.k8s.io" || sl.DeletionTimestamp != nil || owner == nil || owner.Kind != "Service" || owner.APIVersion != "v1" || owner.UID != svc.UID || owner.Name != svc.Name {
				return nil, false
			}
			for _, e := range sl.Endpoints {
				ref := e.TargetRef
				if ref == nil || ref.Kind != "Pod" || ref.Namespace != ns || ref.UID == "" || e.Conditions.Ready == nil || !*e.Conditions.Ready || e.Conditions.Terminating != nil && *e.Conditions.Terminating || e.Conditions.Serving != nil && !*e.Conditions.Serving || len(e.Addresses) != 1 {
					return nil, false
				}
				// Deduplicate repeated entries. Mixed address families are unsupported.
				id := string(ref.UID)
				if prev, exists := ips[id]; exists && prev != e.Addresses[0] {
					return nil, false
				}
				ips[id] = e.Addresses[0]
			}
		}
		return ips, len(ips) > 0 && len(ips) <= maxInterceptors
	}
	membersBefore, ok := members()
	if !ok {
		return
	}
	var list core.PodList
	if read(ctx, prefix+"/pods?limit=9&labelSelector="+url.QueryEscape(labels.SelectorFromSet(svc.Spec.Selector).String()), &list) != nil || list.Continue != "" || len(list.Items) != len(membersBefore) {
		return
	}
	pods := make([]HTTPPod, 0, len(list.Items))
	seen := map[string]bool{}
	for _, p := range list.Items {
		ip, ok := membersBefore[string(p.UID)]
		addr, err := netip.ParseAddr(ip)
		if seen[string(p.UID)] || !ok || err != nil || !addr.IsGlobalUnicast() || addr.Is4In6() || addr.Zone() != "" || ip == "168.63.129.16" || ip == "100.100.100.200" || ip == "fd00:ec2::254" || ip == "fd20:ce::254" || p.Namespace != ns || len(validation.IsDNS1123Subdomain(p.Name)) > 0 || p.DeletionTimestamp != nil || p.Spec.HostNetwork || p.Status.Phase != core.PodRunning || p.Status.PodIP != ip || p.Status.HostIP == ip || slices.ContainsFunc(p.Status.HostIPs, func(v core.HostIP) bool { return v.IP == ip }) || !labels.SelectorFromSet(svc.Spec.Selector).Matches(labels.Set(p.Labels)) {
			return
		}
		var start int64
		for _, c := range p.Spec.Containers {
			if slices.ContainsFunc(c.Ports, func(port core.ContainerPort) bool {
				return port.Name == "admin" && port.ContainerPort == 9090 && port.Protocol == core.ProtocolTCP
			}) {
				for _, cs := range p.Status.ContainerStatuses {
					if cs.Name == c.Name && cs.Ready && cs.State.Running != nil {
						start = cs.State.Running.StartedAt.UnixMilli()
					}
				}
			}
		}
		if start <= 0 {
			return
		}
		seen[string(p.UID)] = true
		pods = append(pods, HTTPPod{p.Name, ip, string(p.UID), start})
	}
	slices.SortFunc(pods, func(a, b HTTPPod) int { return strings.Compare(a.uid, b.uid) })
	responses := make([]httpResponse, len(pods))
	var wg sync.WaitGroup
	for i, p := range pods {
		wg.Go(func() {
			var resp httpResponse
			if fetch(ctx, p, "/insights/http-demand?"+query.Encode(), &resp) == nil && resp.Version == 1 && len(resp.Rows) <= len(selected) {
				responses[i] = resp
			}
		})
	}
	wg.Wait()
	after, ok := members()
	stable := ok && maps.Equal(membersBefore, after)
	for key, s := range selected {
		if d := sumHTTP(key, s.Config, pods, responses, stable, now().UnixMilli()); d != nil {
			s.Sample.HTTPDemand = d
		}
	}
}

type httpResponse struct {
	Pod     string
	Version int
	At      int64
	Rows    []httpRow
}
type gatewayProof struct {
	Expected []string
	Reported map[string]string
}
type httpRow struct {
	Gateways                                           *gatewayProof
	Mixed                                              bool
	Key, OwnerUID, UID, Mode                           string
	Generation, Target, WindowMS, BucketMS, ExternalAt int64
	Rate                                               *float64
	InFlight                                           *int
}

func sumHTTP(key string, c Config, pods []HTTPPod, responses []httpResponse, stable bool, now int64) *HTTPDemand {
	m := c.CeilingMetric
	d := &HTTPDemand{At: now, HTTPSource: HTTPSource{Verified: stable && m.HTTPScaler == "kedify-http"}}
	var rate float64
	var concurrency int
	var route string
	var generation int64
	var members []string
	var count int
	var external, local bool
	var expected []string
	peers := map[string]string{}
	for i, resp := range responses {
		if resp.Pod != pods[i].Name || resp.At <= 0 || resp.At < now-10000 || resp.At > now+5000 {
			return nil
		}
		var row *httpRow
		for j := range resp.Rows {
			if resp.Rows[j].Key == key {
				if row != nil {
					return nil
				}
				row = &resp.Rows[j]
			}
		}
		if row == nil {
			return nil
		}
		r := row
		if r.UID == "" || r.OwnerUID != c.OwnerUID || r.Generation <= 0 || r.Mode != m.HTTPMetric || r.Target <= 0 || r.Target > maxExactMetric/1000 || r.Target*1000 != m.Target {
			return nil
		}
		if count > 0 && (r.UID != route || r.Generation != generation || r.WindowMS != d.WindowMS || r.BucketMS != d.BucketMS) {
			return nil
		}
		route, generation = r.UID, r.Generation
		d.WindowMS, d.BucketMS = r.WindowMS, r.BucketMS
		point := HTTPDemand{HTTPSource: d.HTTPSource, At: resp.At, Rate: r.Rate, InFlight: r.InFlight}
		if !point.measured() {
			return nil
		}
		if r.ExternalAt != 0 {
			if r.ExternalAt > resp.At || r.ExternalAt < resp.At-30000 {
				return nil
			}
			external = true
			d.At = min(d.At, r.ExternalAt)
		}
		if m.HTTPScaler == "kedify-http" {
			g := r.Gateways
			if g == nil || len(g.Expected) == 0 || len(g.Expected) > 8 || len(g.Reported) > 8 {
				d.Verified = false
			} else {
				if expected == nil {
					expected = g.Expected
				} else if !slices.Equal(expected, g.Expected) {
					d.Verified = false
				}
				for uid, epoch := range g.Reported {
					if uid == "" || epoch == "" || peers[uid] != "" || !slices.Contains(expected, uid) {
						d.Verified = false
					}
					peers[uid] = epoch
				}
				if (len(g.Reported) > 0) != (r.ExternalAt > 0) {
					d.Verified = false
				}
			}
			local = local || r.Mixed || (r.ExternalAt == 0 && (*r.Rate > 0 || *r.InFlight > 0))
		}
		if resp.At-pods[i].started < r.WindowMS {
			d.Verified = false
		}
		rate += *r.Rate
		concurrency += *r.InFlight
		count++
		d.At = min(d.At, resp.At)
		members = append(members, fmt.Sprintf("%s/%d", pods[i].uid, pods[i].started))
	}
	// An idle interceptor cannot vouch for a disconnected Envoy. A real zero
	// requires a fresh gateway flush; direct positive traffic remains reportable.
	if count == 0 || !external && (m.HTTPScaler == "kedify-envoy-http" || !local) {
		return nil
	}
	if m.HTTPScaler == "kedify-http" && (len(expected) == 0 || len(peers) != len(expected) || external && local) {
		d.Verified = false
	}
	identity, _ := json.Marshal([]any{route, generation, members, peers})
	d.SourceID = configID(identity)
	d.Rate = &rate
	d.InFlight = &concurrency
	if !d.measured() {
		return nil
	}
	return d
}
