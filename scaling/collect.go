// The reader only receives GET paths. A reader must bound response size and
// distinguish an unserved API from a forbidden or failed read.
package scaling

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"k8s.io/apimachinery/pkg/api/resource"
	"maps"
	"math"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

var ErrForbidden = errors.New("resource read denied")
var ErrNotFound = errors.New("resource not found")

type Reader func(context.Context, string, any) error

const (
	MaxObjects = 64
	MaxOwners  = 16
	kedaAPI    = "/apis/keda.sh/v1alpha1"
	hpaAPI     = "/apis/autoscaling/v2"
	kpaAPI     = "/apis/autoscaling.kedify.io/v1alpha1"
	appsAPI    = "/apis/apps/v1"
)

type Snapshot struct {
	Config Config
	Sample Sample
}
type ownerRef struct {
	APIVersion, Kind, Name, UID string
	Controller                  bool
}
type meta struct {
	ResourceVersion string
	ManagedFields   []struct {
		Manager, Subresource, Operation string
		FieldsV1                        map[string]map[string]json.RawMessage
	}
	Name, Namespace, UID string
	Generation           int64
	DeletionTimestamp    *time.Time
	Labels, Annotations  map[string]string
	OwnerReferences      []ownerRef
}

func (m meta) ownedBy(api, kind, name, uid string) bool {
	for _, ref := range m.OwnerReferences {
		if ref.Controller {
			return ref.APIVersion == api && ref.Kind == kind && ref.Name == name && ref.UID == uid && uid != ""
		}
	}
	return false
}
func (m meta) excluded() bool {
	switch strings.ToLower(m.Labels["insights.kedify.io/scrape"]) {
	case "false", "disabled", "paused":
		return true
	}
	return m.Labels["metrics.keda.kedify.io/skip-collection"] == "true"
}

type ref struct{ APIVersion, Kind, Name string }
type condition struct {
	Type, Status, Reason, Message string
	LastTransitionTime            *time.Time
}
type trigger struct {
	Type, MetricType, Name string
	UseCachedMetrics       bool
	Metadata               map[string]string
}
type behavior struct {
	ScaleDown, ScaleUp struct{ StabilizationWindowSeconds *int }
}
type object struct {
	Metadata meta
	Spec     struct {
		ScaleTargetRef                                                                                             ref
		MinReplicaCount, MaxReplicaCount, PollingInterval, CooldownPeriod, IdleReplicaCount, InitialCooldownPeriod *int
		Triggers                                                                                                   []trigger
		Fallback                                                                                                   json.RawMessage
		Advanced                                                                                                   struct{ ScalingModifiers map[string]any }
	}
	Status struct {
		LastActiveTime      *time.Time
		HpaName             string
		ExternalMetricNames []string
		ResourceMetricNames []string
		TriggersTypes       string
		Conditions          []condition
		Health              map[string]struct {
			Status           string
			NumberOfFailures int
		}
	}
}
type identifier struct {
	Name     string
	Selector struct {
		MatchLabels      map[string]string
		MatchExpressions []json.RawMessage
	}
}
type resourceMetric struct {
	Name, Container string
	Target          struct {
		Type               string
		AverageUtilization *int
	}
	Current struct {
		AverageValue       string
		AverageUtilization *int
	}
}
type metric struct {
	Resource, ContainerResource *resourceMetric
	Type                        string
	External                    *struct {
		Metric  identifier
		Target  struct{ Type, AverageValue string }
		Current struct{ AverageValue string }
	}
}
type controller struct {
	Metadata meta
	Spec     struct {
		ScaleTargetRef           ref
		Metrics                  []metric
		MinReplicas, MaxReplicas *int
		Behavior                 behavior
	}
	Status struct {
		CurrentReplicas, DesiredReplicas *int
		CurrentMetrics                   []metric
		Conditions                       []condition
		ObservedGeneration               *int64
	}
}
type deployment struct {
	Metadata meta
	Spec     struct {
		Replicas *int
		Template struct {
			Spec struct {
				Containers []struct {
					Name      string
					Resources struct{ Requests map[string]string }
				}
				InitContainers []json.RawMessage
				Resources      json.RawMessage
			}
		}
		Selector struct {
			MatchLabels      map[string]string
			MatchExpressions []json.RawMessage
		}
	}
	Status struct {
		ObservedGeneration                                            int64
		Replicas, UpdatedReplicas, ReadyReplicas, UnavailableReplicas int
	}
}
type member struct {
	Metadata meta
	Status   struct {
		Phase      string
		Conditions []condition
	}
}
type list[T any] struct {
	Metadata struct{ Continue string }
	Items    []T
}

func (l list[T]) complete() bool { return l.Metadata.Continue == "" && len(l.Items) <= MaxObjects }
func value(p *int, d int) int {
	if p == nil {
		return d
	}
	return *p
}
func status(conditions []condition, kind string) string {
	for _, c := range conditions {
		if c.Type == kind {
			return c.Status
		}
	}
	return ""
}
func conditionReason(conditions []condition, kind string) string {
	for _, c := range conditions {
		if c.Type == kind {
			return c.Reason
		}
	}
	return ""
}
func path(api, ns, resource string) string {
	return api + "/namespaces/" + url.PathEscape(ns) + "/" + resource
}
func listed(p string) string { return p + "?limit=" + strconv.Itoa(MaxObjects+1) }
func targets(r ref, name string, defaults bool) bool {
	if defaults && r.APIVersion == "" {
		r.APIVersion = "apps/v1"
	}
	if defaults && r.Kind == "" {
		r.Kind = "Deployment"
	}
	return r.APIVersion == "apps/v1" && r.Kind == "Deployment" && r.Name == name && name != ""
}

var metricPathName = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
var dnsName = regexp.MustCompile(`^[a-z0-9]([-a-z0-9.]*[a-z0-9])?$`)

// Collect reads at most MaxOwners ScaledObjects in one authorized namespace.
// An empty optionalName selects all owners. Skipped inventories never imply zero writers.
func Collect(ctx context.Context, read Reader, ns, optionalName, operatorNamespace string, now func() time.Time) ([]Snapshot, error) {
	var names []string
	if optionalName != "" {
		names = []string{optionalName}
	}
	return CollectOwners(ctx, read, ns, names, operatorNamespace, now)
}

// CollectOwners evaluates the selected owners against the full namespace writer
// inventory. A nil selection includes all owners, subject to MaxOwners.
func CollectOwners(ctx context.Context, read Reader, ns string, names []string, operatorNamespace string, now func() time.Time) ([]Snapshot, error) {
	if len(names) > MaxOwners {
		return nil, errors.New("scaling owner budget exceeded")
	}
	if len(ns) > 63 || !dnsName.MatchString(ns) {
		return nil, errors.New("one namespace is required")
	}
	readStart := now().UnixMilli()
	var sos list[object]
	if err := read(ctx, listed(path(kedaAPI, ns, "scaledobjects")), &sos); err != nil {
		return nil, err
	}
	if !sos.complete() {
		return nil, errors.New("ScaledObject inventory exceeds budget")
	}
	var hpas, kpas list[controller]
	he := read(ctx, listed(path(hpaAPI, ns, "horizontalpodautoscalers")), &hpas)
	ke := read(ctx, listed(path(kpaAPI, ns, "kedifypodautoscalers")), &kpas)
	// A namespace list can be forbidden even when the optional KPA CRD is
	// absent. Discovery distinguishes that case without granting KPA access.
	if ke != nil && !errors.Is(ke, ErrNotFound) {
		var discovery struct{ Resources []struct{ Name string } }
		discoveryErr := read(ctx, kpaAPI, &discovery)
		if errors.Is(discoveryErr, ErrNotFound) {
			ke = ErrNotFound
		} else if discoveryErr == nil && discovery.Resources != nil {
			installed := false
			for _, resource := range discovery.Resources {
				if resource.Name == "kedifypodautoscalers" {
					installed = true
					break
				}
			}
			if !installed {
				ke = ErrNotFound
			}
		}
	}
	complete := he == nil && hpas.complete() && (ke == nil && kpas.complete() || errors.Is(ke, ErrNotFound))
	opUID, opVersion := "", ""
	if len(sos.Items) > 0 && dnsName.MatchString(operatorNamespace) {
		var op struct {
			Metadata meta
			Spec     struct {
				Template struct {
					Spec struct {
						Containers []struct{ Name, Image string }
					}
				}
			}
			Status struct {
				ObservedGeneration                       int64
				Replicas, UpdatedReplicas, ReadyReplicas int
			}
		}
		if read(ctx, path(appsAPI, operatorNamespace, "deployments/keda-operator"), &op) == nil && op.Metadata.DeletionTimestamp == nil && op.Metadata.Generation == op.Status.ObservedGeneration && op.Status.Replicas > 0 && op.Status.ReadyReplicas == op.Status.Replicas && op.Status.UpdatedReplicas == op.Status.Replicas {
			for _, container := range op.Spec.Template.Spec.Containers {
				image, _, _ := strings.Cut(container.Image, "@")
				tag, ok := strings.CutPrefix(image, "ghcr.io/kedify/keda-operator:")
				if container.Name == "keda-operator" && ok && supportedKEDA(tag) {
					opUID, opVersion = op.Metadata.UID, tag
				}
			}
		}
	}
	var out []Snapshot
	for _, so := range sos.Items {
		if so.Metadata.excluded() || names != nil && !slices.Contains(names, so.Metadata.Name) {
			continue
		}
		if len(out) == MaxOwners {
			return nil, errors.New("scaling owner budget exceeded")
		}
		c := Config{OperatorUID: opUID, Namespace: ns, Owner: so.Metadata.Name, OwnerUID: so.Metadata.UID, Generation: so.Metadata.Generation, Target: so.Spec.ScaleTargetRef.Name}
		c.ControllerEvidence = true
		c.TriggerCount = len(so.Spec.Triggers)
		if c.TriggerCount > 1 {
			c.Driver = &DriverConfig{}
		}
		c.RedisExtension = len(so.Spec.Triggers) == 1 && so.Spec.Triggers[0].Type == "redis" && so.Spec.Triggers[0].Metadata["activationListLength"] == "1"
		snap := Snapshot{Config: c}
		if !complete {
			snap.Sample.ControllerIssue = "Controller inventory is incomplete"
		} else {
			snap.Sample.ControllerIssue = observe(ctx, read, &snap, so, sos.Items, hpas.Items, kpas.Items, opVersion, now)
		}
		if snap.Sample.ControllerIssue != "" {
			snap.Sample.DriverSelection, snap.Sample.DriverReadings = 0, nil
			snap.Sample.Issue = snap.Sample.ControllerIssue
		}
		snap.Sample.ReadStart = readStart
		snap.Sample.At = now().UnixMilli()
		if snap.Sample.Issue != "excluded" {
			out = append(out, snap)
		}
	}
	return out, nil
}

func supportedKEDA(version string) bool {
	return version == "v2.21.0-3" || version == "v2.21.2-0"
}

// HasVerifiedOperator excludes mixed-version evidence from older collectors.
// They copied the HPA label and operator UID even when an unsupported version
// stopped collection before the workload and release were verified.
func (c Config) HasVerifiedOperator() bool {
	return c.OperatorUID != "" && supportedKEDA(c.Version) &&
		(c.Version == "v2.21.0-3" || c.TargetUID != "" && c.Release != "")
}

func observe(ctx context.Context, read Reader, s *Snapshot, so object, all []object, hpas, kpas []controller, opVersion string, now func() time.Time) string {
	c := &s.Config
	if so.Metadata.Namespace != c.Namespace || !dnsName.MatchString(c.Target) || so.Metadata.DeletionTimestamp != nil || c.OwnerUID == "" || !targets(so.Spec.ScaleTargetRef, c.Target, true) {
		return "Target is deleted or unsupported"
	}
	var selected controller
	writers := 0
	for _, other := range all {
		if other.Metadata.UID != c.OwnerUID && targets(other.Spec.ScaleTargetRef, c.Target, true) {
			return "Multiple ScaledObjects target this workload"
		}
	}
	for _, group := range []struct {
		kind  string
		items []controller
	}{{"HorizontalPodAutoscaler", hpas}, {"KedifyPodAutoscaler", kpas}} {
		for _, h := range group.items {
			if targets(h.Spec.ScaleTargetRef, c.Target, false) {
				writers++
				selected = h
				c.ControllerKind = group.kind
			}
		}
	}
	if writers != 1 || !selected.Metadata.ownedBy("keda.sh/v1alpha1", "ScaledObject", c.Owner, c.OwnerUID) || selected.Metadata.DeletionTimestamp != nil {
		return "Missing or competing autoscaler owner"
	}
	if selected.Metadata.excluded() {
		return "excluded"
	}
	c.Controller = selected.Metadata.Name
	c.ControllerUID = selected.Metadata.UID
	c.Version = selected.Metadata.Labels["app.kubernetes.io/version"]
	if c.Version != opVersion {
		// A rolling upgrade can leave the generated HPA on the previous build.
		c.OperatorUID = ""
	}
	c.ControllerGeneration = selected.Metadata.Generation
	c.ControllerMin, c.ControllerMax = selected.Spec.MinReplicas, selected.Spec.MaxReplicas
	c.ControllerAPIVersion = "autoscaling/v2"
	if c.ControllerKind == "KedifyPodAutoscaler" {
		c.ControllerAPIVersion = "autoscaling.kedify.io/v1alpha1"
	}
	c.ScaleUpSeconds = selected.Spec.Behavior.ScaleUp.StabilizationWindowSeconds
	c.ScaleDownSeconds = selected.Spec.Behavior.ScaleDown.StabilizationWindowSeconds
	s.Sample.Current = selected.Status.CurrentReplicas
	s.Sample.ControllerDesired = selected.Status.DesiredReplicas
	// A class change can precede replacement of the generated object.
	// Group routing and shard attribution need their own effective topology.
	if class := strings.TrimSpace(so.Metadata.Annotations["autoscaling.kedify.io/class"]); class != "" && (class != "hpa" || c.ControllerKind != "HorizontalPodAutoscaler") && (class != "kpa" || c.ControllerKind != "KedifyPodAutoscaler") {
		return "Requested and generated controller classes differ"
	}
	if strings.TrimSpace(so.Metadata.Annotations["scalinggroup.kedify.io/group"]) != "" {
		return "Verify scaling-group ownership"
	}
	if c.ControllerKind != "HorizontalPodAutoscaler" {
		if _, issue := observeTarget(ctx, read, s); issue != "" {
			return issue
		}
		return "Verify the KPA version and effective defaults"
	}
	if c.Controller != so.Status.HpaName || selected.Metadata.Labels["app.kubernetes.io/managed-by"] != "keda-operator" {
		return "Generated controller identity is unconfirmed"
	}
	if so.Metadata.Labels["kedify.io/shard"] != "" || so.Metadata.Labels["kedify.io/shard-pool"] != "" {
		return "Verify the assigned operator shard"
	}
	if c.OperatorUID == "" {
		return "Verify the installed KEDA version"
	}
	if c.Version == "v2.21.2-0" {
		for _, trigger := range so.Spec.Triggers {
			if isHTTPScaler(trigger.Type) {
				return "Verify the HTTP add-on version"
			}
		}
	}
	if observed := selected.Status.ObservedGeneration; observed != nil && *observed != selected.Metadata.Generation {
		return "Controller generation is stale"
	}
	c.Min = value(so.Spec.MinReplicaCount, 0)
	c.Max = value(so.Spec.MaxReplicaCount, 100)
	c.PollSeconds = value(so.Spec.PollingInterval, 30)
	c.CooldownSeconds = value(so.Spec.CooldownPeriod, 300)
	for k := range so.Metadata.Annotations {
		if strings.HasPrefix(k, "autoscaling.keda.sh/paused") || k == "autoscaling.keda.sh/force-activation" {
			return "Activation is overridden on the ScaledObject"
		}
	}
	c.IdleReplicas = so.Spec.IdleReplicaCount
	c.InitialCooldown = value(so.Spec.InitialCooldownPeriod, 0)
	c.CooldownExplicit = so.Spec.CooldownPeriod != nil
	if value(selected.Spec.MaxReplicas, 0) != c.Max || value(selected.Spec.MinReplicas, 1) != max(c.Min, 1) {
		return "Generated settings differ from the owner"
	}
	d, issue := observeTarget(ctx, read, s)
	if issue != "" {
		return issue
	}
	if c.Driver != nil {
		c.Driver, s.Sample.DriverSelection, s.Sample.DriverReadings = observeDrivers(so, selected)
	}
	if reason := conditionReason(so.Status.Conditions, "Ready"); reason == "TriggerError" || reason == "PartialTriggerError" {
		return triggerErrorIssue
	}
	if status(so.Status.Conditions, "Ready") != "True" || status(so.Status.Conditions, "Fallback") != "False" || status(so.Status.Conditions, "Paused") != "False" || status(selected.Status.Conditions, "AbleToScale") != "True" {
		return "Controller is unhealthy, paused or in fallback"
	}
	for _, h := range so.Status.Health {
		if h.NumberOfFailures != 0 || h.Status == "Failing" {
			return "Trigger reports scaler errors"
		}
	}
	active := status(so.Status.Conditions, "Active")
	if active != "True" && active != "False" {
		return "Trigger activation is unknown"
	}
	if status(selected.Status.Conditions, "ScalingActive") != "True" && conditionReason(selected.Status.Conditions, "ScalingActive") != "ScalingDisabled" {
		return "Autoscaler metric check is failing"
	}
	s.Sample.Active = pointer(active == "True")
	if so.Status.LastActiveTime != nil {
		s.Sample.LastActive = so.Status.LastActiveTime.UnixMilli()
	}
	if status(selected.Status.Conditions, "ScalingActive") == "True" && status(selected.Status.Conditions, "ScalingLimited") == "True" {
		switch reason := conditionReason(selected.Status.Conditions, "ScalingLimited"); reason {
		case "TooManyReplicas", "TooFewReplicas":
			s.Sample.Limit = reason
			s.Sample.LimitCurrent = conditionReason(selected.Status.Conditions, "AbleToScale") == "ReadyForNewScale"
		}
	}
	c.CeilingMetric = ceilingMetric(so, selected, d)
	c.ReactiveActivation = reactiveActivation(so, selected, *c)
	pair := c.TriggerCount == 2 && c.Driver != nil && len(c.Driver.Signals) == 2
	if pair {
		for i, t := range so.Spec.Triggers {
			if isKafkaScaler(t.Type) {
				c.Driver.Signals[i].PartitionBounded = partitionCapacityKnown(t)
			}
			if t.Type == "cpu" {
				c.Driver.Signals[i].RequestMilliCPU = cpuRequest(d, t.Metadata["containerName"])
			}
		}
	}
	atFloor := s.Sample.Limit == "TooFewReplicas" && cpuFloorEligible(*c)
	if s.Sample.LimitCurrent && (s.Sample.Limit == "TooManyReplicas" || atFloor) {
		if c.CeilingMetric != nil {
			s.Sample.CeilingReading = c.CeilingMetric.current(selected, c.Owner)
		}
		if s.Sample.CeilingReading != nil || (pair && pairProof(so, selected, *s)) {
			s.Sample.CeilingTargetVersion = targetVersion(d.Metadata.ResourceVersion)
			s.Sample.CeilingLimitedSince = limitSince(selected.Status.Conditions)
		}
	}
	if len(so.Spec.Triggers) == 1 && c.CeilingMetric == nil {
		c.CeilingIssue = ceilingIssue(so)
	}
	if raw, set := so.Metadata.Annotations["insights.kedify.io/max-safe-replicas"]; set {
		safe, err := strconv.ParseInt(raw, 10, 32)
		if err != nil || safe < 1 {
			c.CeilingIssue = "invalid-capacity"
		} else {
			c.MaxSafeReplicas = int(safe)
		}
	}
	if c.RedisExtension {
		s.Sample.Issue = observeRedis(ctx, read, s, so, selected, d, now)
		return s.Sample.ControllerIssue
	}
	return ""
}

func observeRedis(ctx context.Context, read Reader, s *Snapshot, so object, selected controller, d deployment, now func() time.Time) string {
	c := &s.Config
	if len(so.Spec.Triggers) != 1 || so.Spec.Triggers[0].Type != "redis" || so.Spec.Triggers[0].UseCachedMetrics || len(so.Spec.Advanced.ScalingModifiers) > 0 || len(so.Spec.Fallback) > 0 && string(so.Spec.Fallback) != "null" || so.Spec.IdleReplicaCount != nil || value(so.Spec.InitialCooldownPeriod, 0) > 0 {
		return "Verify trigger mapping, cache and fallback"
	}
	t := so.Spec.Triggers[0]
	if t.MetricType != "" && t.MetricType != "AverageValue" {
		return "Unsupported trigger metric semantics"
	}
	var err error
	c.TargetItems, err = setting(t.Metadata, "listLength", 5)
	if err != nil {
		return "Invalid Redis scaling target"
	}
	c.ActivationItems, err = setting(t.Metadata, "activationListLength", 0)
	if err != nil {
		return "Invalid Redis activation threshold"
	}
	if len(so.Status.ExternalMetricNames) != 1 || len(selected.Spec.Metrics) != 1 {
		return "Trigger metric identity is ambiguous"
	}
	c.Metric = so.Status.ExternalMetricNames[0]
	m := selected.Spec.Metrics[0]
	if !matchesExternalSettings(so, 0, t, c.Metric, int64(c.TargetItems)*1000) || !metricPathName.MatchString(c.Metric) || len(c.Metric) > 253 || m.Type != "External" || m.External == nil || m.External.Metric.Name != c.Metric || m.External.Metric.Selector.MatchLabels["scaledobject.keda.sh/name"] != c.Owner || len(m.External.Metric.Selector.MatchLabels) != 1 || len(m.External.Metric.Selector.MatchExpressions) > 0 || m.External.Target.Type != "AverageValue" || quantity(m.External.Target.AverageValue) != float64(c.TargetItems) || value(selected.Spec.MaxReplicas, 0) != c.Max || value(selected.Spec.MinReplicas, 1) != max(c.Min, 1) {
		return "Generated settings differ from the owner"
	}
	c.Mapped = true
	for _, m := range selected.Status.CurrentMetrics {
		if status(selected.Status.Conditions, "ScalingActive") == "True" && m.Type == "External" && m.External != nil && m.External.Metric.Name == c.Metric {
			if v := quantity(m.External.Current.AverageValue); v >= 0 {
				s.Sample.Average = pointer(v)
			}
		}
	}
	if issue := observePods(ctx, read, s, d); issue != "" {
		s.Sample.ControllerIssue = issue
		return issue
	}
	var raw struct {
		Items []struct {
			MetricName, Value string
			Timestamp         time.Time
		}
	}
	p := path("/apis/external.metrics.k8s.io/v1beta1", c.Namespace, c.Metric) + "?labelSelector=" + url.QueryEscape("scaledobject.keda.sh/name="+c.Owner)
	if err := read(ctx, p, &raw); errors.Is(err, ErrForbidden) {
		return "Raw trigger read is denied"
	} else if err != nil || len(raw.Items) != 1 || raw.Items[0].MetricName != c.Metric {
		return "Raw trigger read is unavailable"
	}
	item := raw.Items[0]
	v := quantity(item.Value)
	age := now().Sub(item.Timestamp)
	if v < 0 || math.Trunc(v) != v || age < -clockSkew || age > MaxGap {
		return "Raw trigger reading is stale or invalid"
	}
	s.Sample.Raw = pointer(v)
	s.Sample.RawAt = item.Timestamp.UnixMilli()
	// Config-sensitive reads span multiple API resources. Reject a concurrent
	// spec change, including an owner recreated under the same name.
	var end object
	if err := read(ctx, path(kedaAPI, c.Namespace, "scaledobjects/"+url.PathEscape(c.Owner)), &end); err != nil || end.Metadata.UID != c.OwnerUID || end.Metadata.Generation != c.Generation || !maps.Equal(end.Metadata.Annotations, so.Metadata.Annotations) || end.Metadata.DeletionTimestamp != nil {
		s.Sample.ControllerIssue = "ScaledObject changed during observation"
		return s.Sample.ControllerIssue
	}
	return ""
}

func observeTarget(ctx context.Context, read Reader, s *Snapshot) (deployment, string) {
	c := &s.Config
	var d deployment
	if err := read(ctx, path(appsAPI, c.Namespace, "deployments/"+url.PathEscape(c.Target)), &d); err != nil || d.Metadata.DeletionTimestamp != nil || d.Metadata.UID == "" {
		return d, "Workload target is missing or unreadable"
	}
	if d.Metadata.excluded() {
		return d, "excluded"
	}
	for _, mf := range d.Metadata.ManagedFields {
		if _, ok := mf.FieldsV1["f:spec"]["f:replicas"]; !ok {
			continue
		}
		switch mf.Manager {
		case "keda", "horizontal-pod-autoscaler", "kube-controller-manager", "kubectl-create":
		default:
			return d, "Another field manager owns workload replicas"
		}
	}
	c.TargetUID = d.Metadata.UID
	c.Release = d.Metadata.Annotations["deployment.kubernetes.io/revision"]
	if c.Release == "" || len(d.Spec.Selector.MatchLabels) == 0 || len(d.Spec.Selector.MatchExpressions) > 0 {
		return d, "Rollout or workload revision is unresolved"
	}
	if d.Metadata.Generation != d.Status.ObservedGeneration || d.Status.UpdatedReplicas != d.Status.Replicas {
		return d, "Rollout or workload revision is unresolved"
	}
	s.Sample.Desired = d.Spec.Replicas
	s.Sample.Ready = pointer(d.Status.ReadyReplicas)
	s.Sample.Pods = pointer(d.Status.Replicas)
	return d, ""
}
func observePods(ctx context.Context, read Reader, s *Snapshot, d deployment) string {
	c := &s.Config
	var parts []string
	for k, v := range d.Spec.Selector.MatchLabels {
		parts = append(parts, k+"="+v)
	}
	filter := "&labelSelector=" + url.QueryEscape(strings.Join(parts, ","))
	var sets, pods list[member]
	if read(ctx, listed(path(appsAPI, c.Namespace, "replicasets"))+filter, &sets) != nil || !sets.complete() || read(ctx, listed(path("/api/v1", c.Namespace, "pods"))+filter, &pods) != nil || !pods.complete() {
		return "Pod or revision inventory is incomplete"
	}
	current := ""
	for _, rs := range sets.Items {
		if rs.Metadata.ownedBy("apps/v1", "Deployment", c.Target, c.TargetUID) && rs.Metadata.Annotations["deployment.kubernetes.io/revision"] == c.Release {
			if current != "" {
				return "Overlapping rollout revisions"
			}
			current = rs.Metadata.UID
		}
	}
	if current == "" {
		return "Current ReplicaSet is unknown"
	}
	c.ReplicaSetUID = current
	if d.Metadata.Generation != d.Status.ObservedGeneration || d.Status.UpdatedReplicas != d.Status.Replicas {
		return "Rollout or workload revision is unresolved"
	}
	ready := 0
	for _, pod := range pods.Items {
		if pod.Metadata.excluded() {
			return "excluded"
		}
		if len(pod.Metadata.OwnerReferences) != 1 || !pod.Metadata.ownedBy("apps/v1", "ReplicaSet", pod.Metadata.OwnerReferences[0].Name, current) || pod.Metadata.DeletionTimestamp != nil {
			return "Overlapping rollout or terminating Pods"
		}
		if pod.Status.Phase == "Unknown" {
			return "Pod readiness is changing"
		}
		switch status(pod.Status.Conditions, "Ready") {
		case "True":
			ready++
		case "False":
		case "":
			if pod.Status.Phase != "Pending" {
				return "Pod readiness is changing"
			}
		default:
			return "Pod readiness is changing"
		}
	}
	if ready != d.Status.ReadyReplicas || len(pods.Items) != d.Status.Replicas {
		return "Pod readiness is changing"
	}
	s.Sample.Desired = d.Spec.Replicas
	s.Sample.Ready = pointer(ready)
	s.Sample.Pods = pointer(len(pods.Items))
	return ""
}
func quantity(raw string) float64 {
	if raw == "" {
		return -1
	}
	q, err := resource.ParseQuantity(raw)
	if err != nil {
		return -1
	}
	v := q.AsApproximateFloat64()
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return -1
	}
	return v
}
func setting(m map[string]string, k string, d int) (int, error) {
	if raw, ok := m[k]; ok {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 0 {
			return 0, fmt.Errorf("invalid %s", k)
		}
		return n, nil
	}
	return d, nil
}
