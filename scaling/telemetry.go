package scaling

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"sort"
)

const MetricName = "kedify_insights_scaledobject"

type Reading struct {
	Namespace, Owner, Key, Field, Config, Issue string
	At                                          int64
	Value                                       float64
}

func configID(raw []byte) string { sum := sha256.Sum256(raw); return hex.EncodeToString(sum[:16]) }

// Config metadata appears on one info series per effective configuration.
// Sample values and observation timestamps are gauges, never labels.
func Readings(snapshot Snapshot) []Reading {
	c, s := snapshot.Config, snapshot.Sample
	raw, err := json.Marshal(c)
	if err != nil || len(raw) > 4096 {
		return nil
	}
	base := Reading{Namespace: c.Namespace, Owner: c.Owner, Key: configID(raw), At: s.At}
	info := base
	info.Field = "config"
	info.Config = string(raw)
	info.Value = 1
	state := base
	state.Field = "state"
	state.Issue = s.Issue
	state.Value = 1
	out := []Reading{info, state}
	if s.HTTPDemand != nil {
		out = s.HTTPDemand.appendReadings(out, base)
	}
	if c.ControllerEvidence {
		controller := base
		controller.Field = "controller_state"
		controller.Issue = s.ControllerIssue
		switch s.Limit {
		case "TooManyReplicas":
			controller.Value = 1
		case "TooFewReplicas":
			controller.Value = -1
		}
		out = append(out, controller)
	}
	add := func(field string, v float64) { r := base; r.Field = field; r.Value = v; out = append(out, r) }
	if s.ControllerIssue == "" && s.DriverSelection != 0 {
		add("driver_selection", float64(s.DriverSelection))
	}
	if s.ControllerIssue == "" && len(s.DriverReadings) == 2 {
		for i, k := range driverReadingFields {
			if v := s.DriverReadings[i]; v != nil {
				add(k, float64(*v))
			}
		}
	}
	if s.CeilingTargetVersion > 0 {
		add("ceiling_target_version", float64(s.CeilingTargetVersion))
	}
	if s.CeilingLimitedSince > 0 {
		add("ceiling_conditions_since_ms", float64(s.CeilingLimitedSince))
	}
	if s.CeilingReading != nil {
		add("ceiling_reading", float64(*s.CeilingReading))
	}
	if s.LimitCurrent && s.Limit != "" {
		add("limit_current", 1)
	}
	if s.ReadStart > 0 {
		add("read_start_ms", float64(s.ReadStart))
	}
	if s.LastActive > 0 || s.Raw != nil {
		add("last_active_ms", float64(s.LastActive))
	}
	if s.ControllerDesired != nil {
		add("controller_desired", float64(*s.ControllerDesired))
	}
	if s.Raw != nil {
		add("raw_items", *s.Raw)
		add("raw_time_ms", float64(s.RawAt))
	}
	if s.Average != nil {
		add("items_per_replica", *s.Average)
	}
	if s.Active != nil {
		n := 0.
		if *s.Active {
			n = 1
		}
		add("active", n)
	}
	for _, f := range []struct {
		name string
		v    *int
	}{{"current", s.Current}, {"desired", s.Desired}, {"ready", s.Ready}, {"pods", s.Pods}} {
		if f.v != nil {
			add(f.name, float64(*f.v))
		}
	}
	return out
}

// Histories joins fields only at identical observation timestamps. Unknown
// config IDs and duplicate fields fail closed instead of filling prior values.
func Histories(rows []Reading) ([]Input, error) {
	type key struct {
		ns, name, id string
		at           int64
	}
	type entry struct {
		s      Snapshot
		fields map[string]bool
	}
	entries := map[key]*entry{}
	for _, r := range rows {
		if r.At <= 0 || math.IsNaN(r.Value) || math.IsInf(r.Value, 0) {
			return nil, fmt.Errorf("invalid scaler observation")
		}
		k := key{r.Namespace, r.Owner, r.Key, r.At}
		e := entries[k]
		if e == nil {
			e = &entry{fields: map[string]bool{}}
			entries[k] = e
		}
		if e.fields[r.Field] {
			return nil, fmt.Errorf("duplicate scaler reading")
		}
		e.fields[r.Field] = true
		s := &e.s.Sample
		s.At = r.At
		switch r.Field {
		case "config":
			if len(r.Config) > 4096 || configID([]byte(r.Config)) != r.Key || json.Unmarshal([]byte(r.Config), &e.s.Config) != nil || e.s.Config.Namespace != r.Namespace || e.s.Config.Owner != r.Owner {
				return nil, fmt.Errorf("invalid scaler identity")
			}
		case "http_observed_ms", "http_arrivals_per_bucket", "http_in_flight":
			if s.HTTPDemand == nil {
				s.HTTPDemand = &HTTPDemand{}
			}
			d := s.HTTPDemand
			switch r.Field {
			case "http_observed_ms":
				if r.Value > 0 && r.Value < maxExactMetric && math.Trunc(r.Value) == r.Value && len(r.Config) <= 256 && json.Unmarshal([]byte(r.Config), &d.HTTPSource) == nil {
					d.At = int64(r.Value)
				}
			case "http_arrivals_per_bucket":
				if r.Value >= 0 && r.Value < maxExactMetric {
					d.Rate = pointer(r.Value)
				}
			case "http_in_flight":
				if r.Value >= 0 && r.Value <= math.MaxInt32 && math.Trunc(r.Value) == r.Value {
					d.InFlight = pointer(int(r.Value))
				}
			}
		case "driver_selection":
			if r.Value >= driverSkipped && r.Value <= maxDriverTriggers && math.Trunc(r.Value) == r.Value {
				s.DriverSelection = int(r.Value)
			}
		case "driver_reading_0", "driver_reading_1":
			if r.Value >= 0 && r.Value <= maxExactMetric && math.Trunc(r.Value) == r.Value {
				if s.DriverReadings == nil {
					s.DriverReadings = make([]*int64, 2)
				}
				i := 0
				if r.Field == driverReadingFields[1] {
					i = 1
				}
				s.DriverReadings[i] = pointer(int64(r.Value))
			}
		case "ceiling_reading", "ceiling_target_version", "ceiling_conditions_since_ms":
			if r.Value <= 0 || r.Value > maxExactMetric || math.Trunc(r.Value) != r.Value {
				// Missing proof holds this owner while other observations remain usable.
				continue
			}
			switch r.Field {
			case "ceiling_reading":
				s.CeilingReading = pointer(int64(r.Value))
			case "ceiling_target_version":
				s.CeilingTargetVersion = int64(r.Value)
			case "ceiling_conditions_since_ms":
				s.CeilingLimitedSince = int64(r.Value)
			}
		case "controller_state":
			s.ControllerIssue = r.Issue
			switch r.Value {
			case 1:
				s.Limit = "TooManyReplicas"
			case -1:
				s.Limit = "TooFewReplicas"
			case 0:
			default:
				return nil, fmt.Errorf("invalid scaling limit")
			}
		case "state":
			s.Issue = r.Issue
		case "limit_current":
			s.LimitCurrent = r.Value == 1
		case "read_start_ms":
			s.ReadStart = int64(r.Value)
		case "last_active_ms":
			s.LastActive = int64(r.Value)
		case "controller_desired":
			s.ControllerDesired = pointer(int(r.Value))
		case "raw_items":
			s.Raw = pointer(r.Value)
		case "raw_time_ms":
			s.RawAt = int64(r.Value)
		case "items_per_replica":
			s.Average = pointer(r.Value)
		case "active":
			if r.Value == 0 || r.Value == 1 {
				s.Active = pointer(r.Value == 1)
			}
		case "current", "desired", "ready", "pods":
			if r.Value < 0 || r.Value > math.MaxInt32 || math.Trunc(r.Value) != r.Value {
				return nil, fmt.Errorf("invalid replica observation")
			}
			n := int(r.Value)
			switch r.Field {
			case "current":
				s.Current = &n
			case "desired":
				s.Desired = &n
			case "ready":
				s.Ready = &n
			case "pods":
				s.Pods = &n
			}
		}
	}
	groups := map[[2]string][]Snapshot{}
	for k, e := range entries {
		if !e.fields["config"] {
			return nil, fmt.Errorf("missing scaler config")
		}
		if e.s.Sample.Raw != nil && !e.fields["last_active_ms"] {
			e.s.Sample.Issue = "Missing last activation time"
		}
		if !e.fields["state"] {
			e.s.Sample.Issue = "Missing scaler state"
		}
		if e.s.Config.ControllerEvidence && !e.fields["controller_state"] {
			e.s.Sample.ControllerIssue = "Missing controller state"
		}
		g := [2]string{k.ns, k.name}
		groups[g] = append(groups[g], e.s)
	}
	histories := make([]Input, 0, len(groups))
	for _, ss := range groups {
		sort.Slice(ss, func(i, j int) bool { return ss[i].Sample.At < ss[j].Sample.At })
		var in Input
		for i, s := range ss {
			if i > 0 && s.Sample.At == ss[i-1].Sample.At {
				return nil, fmt.Errorf("conflicting scaler configuration")
			}
			in.Append(s)
		}
		histories = append(histories, in)
	}
	sort.Slice(histories, func(i, j int) bool {
		a, b := histories[i].Config, histories[j].Config
		if a.Namespace == b.Namespace {
			return a.Owner < b.Owner
		}
		return a.Namespace < b.Namespace
	})
	return histories, nil
}

// ID identifies the exact effective configuration in persisted history.
func (c Config) ID() string { raw, _ := json.Marshal(c); return configID(raw) }
