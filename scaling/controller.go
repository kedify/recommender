package scaling

import (
	"fmt"
	"time"
)

// Stable IDs keep each reviewed setting independent across hourly evaluations.
const (
	ControllerHealth = "scaling-health"
	ReplicaCeiling   = "replica-ceiling"
	ReplicaFloor     = "replica-floor"
	Readiness        = "scaling-readiness"
	Cooldown         = "scaling-cooldown"
)

var ControllerSettings = [...]string{ControllerHealth, ReplicaCeiling, ReplicaFloor, Readiness, Cooldown, ScalingDriver}

// HasHPAIdentity requires the owner, matched KEDA operator, generated HPA and target release.
func (c Config) HasHPAIdentity() bool {
	return c.OwnerUID != "" && c.Generation > 0 && c.OperatorUID != "" && c.Version != "" &&
		c.ControllerKind == "HorizontalPodAutoscaler" && c.ControllerUID != "" &&
		c.TargetUID != "" && c.Release != ""
}

func Findings(in Input, at time.Time) []Result {
	var out []Result
	if in.Config.ControllerEvidence {
		out = controllerFindings(in, at)
		if in.Config.Driver != nil && in.Config.TriggerCount > 1 {
			var issue string
			if len(out) > 0 && out[0].Setting == ControllerHealth {
				issue = out[0].Reason
			}
			out = append(out, driverFinding(in, issue))
		}
	}
	if in.Config.RedisExtension || !in.Config.ControllerEvidence {
		redis := Evaluate(in, at)
		redis.Setting, redis.Title = "redis-activation", "Queue activation"
		if redis.Field != "" {
			redis.Original = pointer(in.Config.ActivationItems)
		}
		out = append(out, redis)
	}
	return out
}

func controllerFindings(in Input, at time.Time) []Result {
	c := in.Config
	r := Result{Config: c, Setting: ControllerHealth, Title: "Scaling status"}
	samples := in.Samples
	hold := func(reason, next string) []Result { r.Reason, r.Next = reason, next; return []Result{r} }
	if len(samples) == 0 || len(samples) > MaxSamples {
		return hold("Missing controller observations", "Collect the ScaledObject, generated autoscaler and target together.")
	}
	last := samples[len(samples)-1]
	r.From, r.To, r.Latest = samples[0].At, last.At, last
	r.Latest.HTTPDemand = latestHTTP(samples)
	for i, s := range samples {
		if i > 0 && s.At <= samples[i-1].At {
			return hold("Observation timestamps conflict", "Collect a new observation window.")
		}
	}
	r.Points = controllerPoints(samples)
	if r.To <= 0 || r.To > at.UnixMilli() || at.UnixMilli()-r.To > Freshness.Milliseconds() {
		return hold("Controller observations are stale", "Check the Agent collection interval and latest observation.")
	}
	if last.ControllerIssue != "" {
		return hold(last.ControllerIssue, "Inspect the ScaledObject conditions, generated controller and workload before tuning.")
	}
	if !c.HasHPAIdentity() || !last.controllerMeasured() {
		return hold("Controller evidence is incomplete", "Verify ownership, the installed controller, workload revision and readiness.")
	}
	var out []Result
	add := func(id, title, field, reason, next string, original *int) {
		f := r
		f.Setting, f.Title, f.Field, f.Reason, f.Next, f.Original = id, title, field, reason, next, original
		out = append(out, f)
	}
	// A clipped HPA desired count alone cannot show demand beyond the bounds.
	// Require a continuous five-minute window with the explicit limit reason.
	stableSince := last.At
	count := 0
	// Idle alone routinely pins a healthy workload at its minimum. Require
	// evidence that the floor also constrained it while serving demand.
	var earliestActive, latestActive int64
	for i := len(samples) - 1; i >= 0; i-- {
		s := samples[i]
		if !s.controllerMeasured() || stableSince-s.At > MaxGap.Milliseconds() || !s.LimitCurrent || s.Limit != last.Limit || *s.Ready != *last.Ready || *s.Desired != *s.Ready || *s.Pods != *s.Ready || s.ControllerDesired == nil || *s.ControllerDesired != *s.Ready {
			break
		}
		stableSince = s.At
		if *s.Active && last.At-s.At <= 5*time.Minute.Milliseconds() {
			if latestActive == 0 {
				latestActive = s.At
			}
			earliestActive = s.At
		}
		count++
	}
	if count >= 3 && last.At-stableSince >= 5*time.Minute.Milliseconds() && c.Min < c.Max {
		switch {
		case last.Limit == "TooManyReplicas" && *last.Ready == c.Max:
			add(ReplicaCeiling, "Replica ceiling", "spec.maxReplicaCount", "The HPA repeatedly requested more replicas than the maximum allows.", "Check demand, latency, downstream capacity and quota before raising the cap.", &c.Max)
			applyCeiling(&out[len(out)-1], samples[len(samples)-count:])
		case last.Limit == "TooFewReplicas" && c.Min > 0 && *last.Ready == c.Min && latestActive-earliestActive >= time.Minute.Milliseconds():
			add(ReplicaFloor, "Replica minimum", "spec.minReplicaCount", "The HPA repeatedly requested fewer replicas than the configured minimum, including during active demand.", "Check availability, disruption tolerance and cold-start requirements before lowering the minimum.", &c.Min)
			applyFloorReduction(&out[len(out)-1], samples[len(samples)-count:])
		}
	}
	// A sustained deficit is actionable even when the trigger units are unknown.
	lagStart := last.At
	for i := len(samples) - 1; i >= 0; i-- {
		s := samples[i]
		if !s.controllerMeasured() || lagStart-s.At > MaxGap.Milliseconds() || *s.Desired <= *s.Ready {
			break
		}
		lagStart = s.At
	}
	if last.At-lagStart >= 2*time.Minute.Milliseconds() {
		add(Readiness, "Replica readiness", "", "Requested replicas stayed unready for at least two minutes.", "Inspect scheduling, startup and readiness probes before changing scaling targets.", nil)
	}
	if c.Min > 0 && c.IdleReplicas == nil && c.CooldownExplicit {
		add(Cooldown, "Scale-to-zero cooldown", "spec.cooldownPeriod", "The positive replica minimum keeps scale-to-zero disabled.", "Review removing the explicit cooldown on this ScaledObject. Check shared template variants first. HPA downscale stabilization still applies.", &c.CooldownSeconds)
		removal := &out[len(out)-1]
		removal.Remove = true
		removal.Confidence = pointer(95)
		removal.ConfidenceReason = "The verified positive replica minimum and absence of an idle override disable scale-to-zero."
	} else if c.Min == 0 && c.IdleReplicas == nil && c.InitialCooldown == 0 && c.TriggerCount == 1 && c.PollSeconds > 0 && c.PollSeconds <= 300 {
		out = append(out, coldReturnFindings(r, samples)...)
	}
	if len(out) == 0 && c.CeilingMetric != nil && c.CeilingMetric.HTTPScaler != "" && r.Latest.HTTPDemand != nil {
		r.Title = "HTTP demand"
		r.Points = httpChartPoints(samples)
		r.Reason = r.Latest.HTTPDemand.Summary()
		r.Next = "No sustained replica ceiling was observed."
		out = append(out, r)
	}
	return out
}

func controllerPoints(samples []Sample) []Sample {
	var points []Sample
	for i, s := range samples {
		if i%((len(samples)+29)/30) == 0 || i == len(samples)-1 {
			points = append(points, s)
		}
	}
	return points
}

func (s Sample) controllerMeasured() bool {
	return s.ControllerIssue == "" && s.Ready != nil && s.Desired != nil && s.Pods != nil && s.Active != nil && *s.Ready >= 0 && *s.Pods >= *s.Ready && *s.Desired >= 0
}

// Follow a ready singleton through natural scale-to-zero, renewed activation,
// observed unready time and recovery. The first two completed returns set the
// candidate. Every subsequent return independently tests that candidate.
func coldReturnFindings(r Result, samples []Sample) []Result {
	c := r.Config
	var warm, inactive, zero, waking, precedingZero bool
	var coldActivations int
	var anchor, start, lastUnready, previous int64
	var episodes, candidate, shortest, longest int
	block := ""
	var lateGap, lastZero bool
	var zeroMillis, episodeZeroMillis int64
	var completedZero []int64
	suffixStart := 0
	reset := func() {
		warm, inactive, zero, waking = false, false, false, false
		episodes, candidate, shortest, longest = 0, 0, 0, 0
		r.WaitLowerBoundMillis, r.WaitLowerBoundSeconds = 0, 0
		block = ""
		lateGap, lastZero, zeroMillis, episodeZeroMillis = false, false, 0, 0
		completedZero = nil
	}
	for i, s := range samples {
		measured := s.controllerMeasured()
		if !measured || previous != 0 && s.At-previous > MaxGap.Milliseconds() {
			precedingZero, coldActivations = false, 0
		}
		// Coarse observations can establish repeated returns from zero even when
		// they cannot measure the delay between activation and readiness.
		if measured {
			if !*s.Active && *s.Pods == 0 && *s.Desired == 0 {
				precedingZero = true
			}
			if precedingZero && *s.Active {
				coldActivations++
				precedingZero = false
			}
		}
		timed := measured && s.ReadStart > 0 && s.ReadStart <= s.At && s.At-s.ReadStart <= MaxGap.Milliseconds()
		if !timed || previous != 0 && s.At-previous > min(MaxGap.Milliseconds(), int64(max(10, c.PollSeconds*2))*1000) {
			reset()
			suffixStart = i
		}
		prevAt := previous
		previous = s.At
		if !timed {
			suffixStart = i + 1
			continue
		}
		active := *s.Active
		// Both kube timestamps are wall clocks. Bound source precision and skew.
		if s.LastActive < 0 || s.LastActive > s.At+clockSkew.Milliseconds() || active && s.ReadStart-s.LastActive > int64(c.PollSeconds)*1000+clockSkew.Milliseconds()*2 {
			reset()
			suffixStart = i + 1
			continue
		}
		atZero := !active && *s.Pods == 0 && *s.Desired == 0
		if lastZero && atZero {
			zeroMillis += s.At - prevAt
			episodeZeroMillis += s.At - prevAt
		}
		lastZero = atZero
		if warm && inactive && active && !zero && *s.Ready == 0 {
			block = "A worker lost readiness while already warm. Check the workload before tuning cooldown."
		}
		if zero && active && *s.Ready > 0 {
			block = "A worker was ready by the first activation observation. Measure that return more closely."
		}
		if waking {
			if active && *s.Ready == 0 {
				lastUnready = s.ReadStart
				continue
			}
			if active && *s.Ready > 0 {
				episodes++
				completedZero = append(completedZero, episodeZeroMillis)
				episodeZeroMillis = 0
				gap := int((start-anchor+999)/1000) + c.PollSeconds + int(clockSkew.Seconds())
				missed := max(int64(0), lastUnready-start)
				if episodes == 1 || gap < shortest {
					shortest = gap
				}
				longest = max(longest, gap)
				if episodes <= 2 {
					// Round upward in whole polls with one additional poll of sampling margin.
					candidate = max(candidate, ((gap+c.PollSeconds-1)/c.PollSeconds+1)*c.PollSeconds)
				} else if gap > candidate {
					lateGap = true
				}
				if missed == 0 {
					block = "A cold return has no measured readiness delay."
				}
				if episodes == 1 || missed < r.WaitLowerBoundMillis {
					r.WaitLowerBoundMillis = missed
					r.WaitLowerBoundSeconds = missed / 1000
				}
			}
			if !active {
				block = "Demand ended before readiness recovery was observed."
			}
			waking, zero, warm, inactive = false, false, false, false
		}
		if active && *s.Ready == 1 && *s.Desired == 1 && *s.Pods == 1 && s.LastActive > 0 {
			// Discard any initial or unpaired zero interval before this ready anchor.
			episodeZeroMillis = 0
			warm = true
			inactive = false
			zero = false
			anchor = s.LastActive
			continue
		}
		if warm && !active && s.LastActive >= anchor {
			anchor = s.LastActive
			if *s.Ready == 1 && *s.Desired == 1 {
				inactive = true
			}
		}
		if warm && inactive && !active && *s.Desired == 0 && *s.Pods == 0 && s.At-anchor >= int64(c.CooldownSeconds)*1000 {
			zero = true
		}
		if zero && active {
			if *s.Ready == 0 && s.LastActive > anchor {
				start, lastUnready = s.At, s.ReadStart
				waking = true
			}
			zero, warm = false, false
		} else if *s.Pods > 1 || *s.Desired > 1 {
			warm, zero = false, false
		}
	}
	if episodes == 0 && coldActivations < 2 {
		return nil
	}
	r.Setting, r.Title, r.Field, r.Original = Cooldown, "Scale-to-zero cooldown", "spec.cooldownPeriod", &c.CooldownSeconds
	r.Episodes = episodes
	r.Reason = fmt.Sprintf("Observed returns after scale-to-zero: %d.", episodes)
	if episodes == 0 {
		r.Reason = "The scale-to-zero and readiness sequence is incomplete."
	}
	switch {
	case waking:
		r.Next = "Wait for the current activation to reach readiness."
	case block != "":
		r.Next = block
	case lateGap:
		r.Next = "A later idle gap exceeded the candidate. Collect more returns before changing cooldown."
	case episodes == 0:
		r.Next = "Capture activity and readiness closer together during a cold return to measure the delay."
	case episodes < 3:
		r.Next = "Observe two comparable cold returns and one later confirming return."
	case longest-shortest > max(c.PollSeconds*2, 5):
		r.Next = "Idle gaps vary too much for one cooldown. Review a warm minimum if every arrival needs a ready worker."
	case candidate <= c.CooldownSeconds:
		r.Next = "The current cooldown already covers the observed gaps."
	default:
		r.Proposed = pointer(candidate)
		r.scoreEpisodes("comparable cold returns with measured readiness delays")
		r.Reason = fmt.Sprintf("Across %d comparable cold returns, workers stayed unready for at least %s. The proposed cooldown covers those observed idle gaps.", episodes, time.Duration(r.WaitLowerBoundMillis)*time.Millisecond)
		r.Next = fmt.Sprintf("Keep the last worker warm for up to %ds longer per idle period. Review the extra idle cost.", candidate-c.CooldownSeconds)
	}
	if !waking && block == "" && episodes >= 3 && r.WaitLowerBoundMillis > 0 && warmIdleCoverage(completedZero, episodeZeroMillis) &&
		longest-shortest > max(c.PollSeconds*2, 5) && c.ReactiveActivation && c.Max >= 1 && c.CeilingIssue != "invalid-capacity" {
		floor := r
		floor.From, floor.Points = samples[suffixStart].At, controllerPoints(samples[suffixStart:])
		floor.Setting, floor.Title, floor.Field = ReplicaFloor, "Replica minimum", "spec.minReplicaCount"
		floor.Original, floor.Proposed = pointer(0), pointer(1)
		floor.Reason = fmt.Sprintf("Across %d cold returns with varying idle gaps, activation preceded readiness by at least %s each time.", episodes, time.Duration(r.WaitLowerBoundMillis)*time.Millisecond)
		floor.Next = "If you want a worker ready for the first arrival after idle, try keeping one worker warm."
		span := floor.To - floor.From
		floor.Warning = fmt.Sprintf("One worker would stay allocated through idle periods. Samples at zero accounted for about %s of the %s observed (%d%%).", (time.Duration(zeroMillis) * time.Millisecond).Round(time.Second), (time.Duration(span) * time.Millisecond).Round(time.Second), 100*zeroMillis/span)
		floor.scoreEpisodes("cold returns with measured activation-to-readiness delays")
		return []Result{r, floor}
	}
	return []Result{r}
}
