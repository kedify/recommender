// Copyright Kedify Inc.
// SPDX-License-Identifier: LicenseRef-Kedify-Commercial-1.0 AND LicenseRef-Kedify-Public-Source-1.0

// Package startup evaluates a measured alternative to an independently
// reviewed steady CPU reduction. It never infers a request from a peak.
package startup

// Observation describes one container lifetime. All times are Unix
// milliseconds. No complete source interval means no CPU estimate.
type Observation struct {
	PodUID          string `json:"podUID"`
	PodName         string `json:"podName"`
	RuntimeID       string `json:"runtimeID"`
	StartedAt       int64  `json:"startedAt"`
	ReadyAt         int64  `json:"readyAt,omitempty"`
	State           string `json:"state"`
	Probe           string `json:"probe"`
	Restarts        int64  `json:"restarts"`
	RequestMilli    int64  `json:"requestMilli"`
	Points          int64  `json:"points,omitempty"`
	WindowStart     int64  `json:"windowStart,omitempty"`
	WindowEnd       int64  `json:"windowEnd,omitempty"`
	SpanMS          int64  `json:"spanMs,omitempty"`
	PeakMilli       int64  `json:"peakMilli,omitempty"`
	MeanMilli       int64  `json:"meanMilli,omitempty"`
	WorkingSetBytes int64  `json:"workingSetBytes,omitempty"`
}

// InsideStartup checks the source interval, including the one-second margins
// for Kubernetes status timestamps. A short valid window can still be shown.
func (o Observation) InsideStartup() bool {
	return o.StartedAt > 0 && o.ReadyAt > o.StartedAt && o.WindowStart > o.StartedAt && o.WindowStart-o.StartedAt >= 1000 &&
		o.WindowEnd > o.WindowStart && o.ReadyAt-o.WindowEnd >= 1000 && o.SpanMS == o.WindowEnd-o.WindowStart
}

// Hold returns the reason to withhold a post-Ready profile. The caller
// separately verifies identity, freshness, ownership and live resize support.
// The only possible change is the same saved decrease, delayed until Ready.
func (o Observation) Hold(before, after, limit int64) string {
	switch {
	case o.State == "failed" || o.State == "restarted" || o.Restarts != 0:
		return "Inspect the exit reason and restart history before changing resources."
	case o.State == "terminating" || o.State == "interrupted":
		return "Startup ended before Ready. Check rollout and termination events."
	case o.State == "timeout":
		return "No Ready transition was seen in two minutes. Check probe events and dependency latency."
	case o.State == "budget":
		return "Startup timing was recorded while the sampler was busy. Measure the next isolated start."
	case o.State != "ready" || o.PodUID == "" || o.PodName == "" || o.RuntimeID == "" || o.StartedAt <= 0 || o.ReadyAt <= o.StartedAt || o.ReadyAt-o.StartedAt > 120000:
		return "Observe a new container from start through its first Ready transition."
	case o.Points < 2 || o.Points > 64 || o.SpanMS < 10000 || !o.InsideStartup() || o.SpanMS > (o.Points-1)*15000 || o.MeanMilli < 0 || o.PeakMilli < o.MeanMilli:
		return "Collect at least ten seconds of CPU readings wholly before Ready. A reading across Ready cannot establish startup demand."
	case before <= 0 || before != o.RequestMilli || after <= 0 || after >= before:
		return "This profile needs a reviewed CPU request reduction from the same startup request."
	case limit <= 0:
		return "Verify a finite CPU limit before reviewing the startup profile."
	case limit < before || o.PeakMilli >= limit:
		return "Check the running CPU limit and throttling. The startup peak may be capped."
	case o.MeanMilli <= after:
		return "Mean CPU before Ready did not exceed the steady request. Short peaks may be missing. Check probe responses and dependency latency."
	}
	return ""
}
