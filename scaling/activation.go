// Package scaling evaluates observations of a single ScaledObject configuration.
// Times are Unix milliseconds. A missing measurement is distinct from zero.
package scaling

import (
	"fmt"
	"math"
	"time"
)

const (
	DetectorVersion = "redis-activation/v1"
	ActivationField = "spec.triggers[0].metadata.activationListLength"
	MaxSamples      = 1440
	MaxGap          = 90 * time.Second
	Freshness       = 3 * time.Minute
)

// Mapped confirms the Redis trigger and generated metric agree. Numeric
// trigger settings are authoritative only with this flag. ControllerMin and
// ControllerMax carry separately observed values, including for a KPA.
type Config struct {
	CeilingIssue       string         `json:"ceilingIssue,omitempty"`
	Driver             *DriverConfig  `json:"driver,omitempty"`
	CeilingMetric      *CeilingMetric `json:"ceilingMetric,omitempty"`
	MaxSafeReplicas    int            `json:"maxSafeReplicas,omitempty"`
	TriggerCount       int            `json:"triggerCount,omitempty"`
	ControllerEvidence bool           `json:"controllerEvidence,omitempty"`
	RedisExtension     bool           `json:"redisExtension,omitempty"`
	CooldownExplicit   bool           `json:"cooldownExplicit,omitempty"`
	IdleReplicas       *int           `json:"idleReplicas,omitempty"`
	InitialCooldown    int            `json:"initialCooldown,omitempty"`
	ReadyWithin        int            `json:"readyWithinSeconds,omitempty"`
	ExtraIdle          int            `json:"maxExtraIdleSeconds,omitempty"`

	ControllerGeneration int64  `json:"controllerGeneration,omitempty"`
	ControllerAPIVersion string `json:"controllerAPIVersion,omitempty"`
	ControllerMin        *int   `json:"controllerMin,omitempty"`
	ControllerMax        *int   `json:"controllerMax,omitempty"`
	Mapped               bool   `json:"mapped,omitempty"`
	OperatorUID          string `json:"operatorUID,omitempty"`
	ReplicaSetUID        string `json:"replicaSetUID,omitempty"`
	Exclusive            bool   `json:"exclusive"`
	Namespace            string `json:"namespace"`
	Owner                string `json:"owner"`
	OwnerUID             string `json:"ownerUID"`
	Generation           int64  `json:"generation"`
	Target               string `json:"target"`
	TargetUID            string `json:"targetUID"`
	Release              string `json:"release"`
	Controller           string `json:"controller"`
	ControllerUID        string `json:"controllerUID"`
	ControllerKind       string `json:"controllerKind"`
	Version              string `json:"version"`
	Metric               string `json:"metric"`
	Min                  int    `json:"min"`
	Max                  int    `json:"max"`
	PollSeconds          int    `json:"pollSeconds"`
	CooldownSeconds      int    `json:"cooldownSeconds"`
	// Nil denotes the cluster controller setting, whose value may not be observable.
	ScaleDownSeconds *int `json:"scaleDownSeconds,omitempty"`
	ScaleUpSeconds   *int `json:"scaleUpSeconds,omitempty"`
	TargetItems      int  `json:"targetItems"`
	ActivationItems  int  `json:"activationItems"`
	WaitSeconds      int  `json:"waitSeconds"`
}

// RedisActivationMaxGap is the largest sample gap accepted for this queue wait objective.
func (c Config) RedisActivationMaxGap() time.Duration {
	if c.WaitSeconds <= 0 || c.WaitSeconds > 86400 {
		return 0
	}
	return min(MaxGap, max(10*time.Second, time.Duration(c.WaitSeconds)*time.Second/2))
}

type Sample struct {
	HTTPDemand           *HTTPDemand `json:"httpDemand,omitempty"`
	DriverSelection      int         `json:"driverSelection,omitempty"`
	DriverReadings       []*int64    `json:"driverReadings,omitempty"`
	CeilingTargetVersion int64       `json:"ceilingTargetVersion,omitempty"`
	CeilingLimitedSince  int64       `json:"ceilingLimitedSince,omitempty"`
	CeilingReading       *int64      `json:"ceilingReading,omitempty"`
	LimitCurrent         bool        `json:"limitCurrent,omitempty"`
	// Earliest receipt boundary for the joined controller and target reads.
	ReadStart       int64  `json:"readStart,omitempty"`
	ControllerIssue string `json:"controllerIssue,omitempty"`
	Limit           string `json:"limit,omitempty"`

	ControllerDesired *int     `json:"controllerDesired,omitempty"`
	LastActive        int64    `json:"lastActive,omitempty"`
	At                int64    `json:"at"`
	Raw               *float64 `json:"raw,omitempty"`
	RawAt             int64    `json:"rawAt,omitempty"`
	Average           *float64 `json:"average,omitempty"`
	Current           *int     `json:"current,omitempty"`
	Desired           *int     `json:"desired,omitempty"`
	Ready             *int     `json:"ready,omitempty"`
	Pods              *int     `json:"pods,omitempty"`
	Active            *bool    `json:"active,omitempty"`
	// Issue is a collector-verified failure, e.g. a missing target or a competing writer.
	Issue string `json:"issue,omitempty"`
}

type Input struct {
	Config  Config   `json:"config"`
	Samples []Sample `json:"samples"`
}

type Result struct {
	DriverHistory        []DriverPeriod `json:"driverHistory,omitempty"`
	WaitLowerBoundMillis int64          `json:"waitLowerBoundMillis,omitempty"`
	Setting              string         `json:"setting,omitempty"`
	Title                string         `json:"title,omitempty"`
	Original             *int           `json:"original,omitempty"`
	Remove               bool           `json:"remove,omitempty"`

	WakeUpperBoundSeconds int64  `json:"wakeUpperBoundSeconds,omitempty"`
	Config                Config `json:"config"`
	Field                 string `json:"field,omitempty"`
	Proposed              *int   `json:"proposed,omitempty"`
	Reason                string `json:"reason"`
	Next                  string `json:"next"`
	From                  int64  `json:"from"`
	To                    int64  `json:"to"`
	Episodes              int    `json:"episodes"`
	WaitLowerBoundSeconds int64  `json:"waitLowerBoundSeconds"`
	Latest                Sample `json:"latest"`
	// A bounded plot of the evaluated observation window, in source units.
	Points []Sample `json:"points,omitempty"`
}

func pointer[T any](v T) *T { return &v }

func Evaluate(in Input, at time.Time) Result {
	c := in.Config
	r := Result{Config: c, Reason: "Missing queue observations", Next: "Collect raw queue depth and worker readiness."}
	if len(in.Samples) == 0 || len(in.Samples) > MaxSamples {
		return r
	}
	last := in.Samples[len(in.Samples)-1]
	r.Latest = last
	r.From = in.Samples[0].At
	r.To = last.At
	for i, s := range in.Samples {
		if i%((len(in.Samples)+29)/30) == 0 || i == len(in.Samples)-1 {
			r.Points = append(r.Points, s)
		}
	}
	if c.Mapped {
		r.Field = ActivationField
	}
	if last.Issue != "" {
		r.Reason = last.Issue
		switch last.Issue {
		case "Raw trigger read is denied":
			r.Next = fmt.Sprintf("Allow the collector to read external metric %s in %s.", c.Metric, c.Namespace)
		case "Raw trigger read is unavailable", "Raw trigger reading is stale or invalid":
			r.Next = "Check the KEDA external metric, its source time and scaler connectivity."
		case "Overlapping rollout or terminating Pods", "Rollout or workload revision is unresolved", "Pod readiness is changing":
			r.Next = "Observe the workload again after one ReplicaSet owns all ready Pods."
		case "Trigger reports scaler errors", "Autoscaler metric check is failing":
			r.Next = "Inspect ScaledObject events and the failing trigger before tuning."
		default:
			r.Next = "Resolve the reported controller or collection condition and observe again."
		}
		return r
	}
	if r.To <= 0 || r.To > at.UnixMilli() || at.UnixMilli()-r.To > Freshness.Milliseconds() {
		r.Reason = "Queue observations are stale"
		return r
	}
	if c.Namespace == "" || c.Owner == "" || c.Target == "" || c.Controller == "" || c.OperatorUID == "" || c.ReplicaSetUID == "" || c.OwnerUID == "" || c.TargetUID == "" || c.Generation < 1 || c.Release == "" || c.ControllerUID == "" || c.Metric == "" {
		r.Reason = "Controller or release identity is incomplete"
		r.Next = "Verify the live owner and target UID."
		return r
	}
	if !c.Mapped || c.ControllerKind != "HorizontalPodAutoscaler" || c.ControllerAPIVersion != "autoscaling/v2" || c.Version != "v2.21.0-3" {
		r.Reason = "Controller defaults need verification"
		r.Next = "Check the installed controller and its generated settings."
		return r
	}
	if c.Min != 0 || c.ActivationItems != 1 || c.TargetItems <= 0 || c.Max < 1 || c.PollSeconds <= 0 {
		r.Reason = "No supported singleton activation change"
		r.Next = "Inspect the queue against its current activation and scaling targets."
		return r
	}
	if !c.Exclusive {
		r.Reason = "Queue consumer ownership is unconfirmed"
		r.Next = "Confirm the target is the only consumer of this queue."
		return r
	}
	maxGap := c.RedisActivationMaxGap().Milliseconds()
	if maxGap == 0 {
		r.Reason = "Queue wait objective is missing"
		r.Next = "Set the acceptable queue wait in seconds."
		return r
	}
	// A complete cold start begins at verified empty/zero, remains at a raw
	// singleton while inactive, then recovers with a ready worker and drains.
	// A long incident counts once. Broken coverage discards the partial episode.
	var cold, qualified, crossed, responded, latestComplete bool
	var start, prev, prevRaw, wait, lastSingleton, wake, initialActive int64
	reset := func() {
		cold, qualified, crossed, responded = false, false, false, false
		start, wait, lastSingleton, wake, initialActive = 0, 0, 0, 0, 0
	}
	for _, s := range in.Samples {
		if prev != 0 && s.At <= prev {
			r.Reason = "Observation timestamps conflict"
			return r
		}
		complete := s.measured() && s.ReadStart > 0 && s.ReadStart <= s.At && s.At-s.ReadStart <= maxGap && s.RawAt > prevRaw && s.At-s.RawAt <= maxGap
		latestComplete = complete
		if s.At-prev > maxGap || !complete {
			reset()
		}
		prev = s.At
		if !complete {
			continue
		}
		prevRaw = s.RawAt
		zero := *s.Pods == 0 && *s.Ready == 0 && *s.Desired == 0
		if *s.Raw == 0 && zero && !*s.Active {
			reset()
			cold = true
			continue
		}
		if !cold {
			continue
		}
		if !crossed && *s.Raw == 1 && zero && !*s.Active {
			if start == 0 {
				start = max(s.At, s.RawAt)
				initialActive = s.LastActive
			}
			if s.LastActive != initialActive {
				reset()
				continue
			}
			// The metric may precede the end of the multi-resource read.
			lastSingleton = min(s.ReadStart, s.RawAt) - clockSkew.Milliseconds()
			// Source precision and bounded clock skew cannot contribute to the proof.
			wait = (min(s.ReadStart, s.RawAt) - start - 2*clockSkew.Milliseconds()) / 1000
			qualified = wait > int64(c.WaitSeconds) && wait >= 2*int64(c.PollSeconds)
			continue
		}
		if !qualified {
			reset()
			continue
		}
		crossed = crossed || *s.Raw > float64(c.ActivationItems)
		if !crossed {
			reset()
			continue
		}
		if !responded && *s.Ready > 0 && *s.Desired > 0 && s.LastActive > initialActive && s.LastActive >= lastSingleton && s.LastActive <= s.At+clockSkew.Milliseconds() {
			wake = (s.At - lastSingleton + 999) / 1000
			if wake+int64(c.PollSeconds) > int64(c.WaitSeconds) {
				reset()
				continue
			}
			responded = true
		}
		if *s.Raw == 0 && responded {
			r.Episodes++
			r.WakeUpperBoundSeconds = max(r.WakeUpperBoundSeconds, wake)
			if r.Episodes == 1 || wait < r.WaitLowerBoundSeconds {
				r.WaitLowerBoundSeconds = wait
			}
			reset()
		}
	}
	if !latestComplete {
		r.Reason = "Current queue or Pod state is unavailable"
		return r
	}
	if r.Episodes < 2 && *last.Ready >= c.Max && *last.Desired >= c.Max {
		r.Reason = "Ready workers are at the replica limit"
		r.Next = "Measure queue growth and drain across comparable bursts before changing the cap."
		return r
	}
	if r.Episodes < 2 {
		r.Reason = "Too few measured activation delays"
		r.Next = "Measure two cold singleton waits followed by worker recovery and drain."
		return r
	}
	r.Proposed = pointer(0)
	r.Reason = fmt.Sprintf("One item stayed queued with zero workers for at least %ds in %d cold starts.", r.WaitLowerBoundSeconds, r.Episodes)
	r.Next = fmt.Sprintf("Wake on one item. Workers became ready within %ds in the measured bursts. Singleton arrivals can start workers more often.", r.WakeUpperBoundSeconds)
	return r
}

const clockSkew = 2 * time.Second

func (s Sample) measured() bool {
	return s.Issue == "" && s.ControllerIssue == "" && s.Raw != nil && !math.IsNaN(*s.Raw) && !math.IsInf(*s.Raw, 0) && *s.Raw >= 0 && math.Trunc(*s.Raw) == *s.Raw &&
		s.Active != nil && s.Pods != nil && *s.Pods >= 0 && s.Ready != nil && *s.Ready >= 0 && *s.Ready <= *s.Pods && s.Desired != nil && *s.Desired >= 0 &&
		s.RawAt > 0 && s.RawAt <= s.At+clockSkew.Milliseconds() && s.At-s.RawAt <= MaxGap.Milliseconds()
}
