package scaling

import (
	"fmt"
	"time"
)

// Episode confidence discounts a possible unseen, dissimilar return. Additional
// independent observations strengthen the evidence without guaranteeing benefit.
func (r *Result) scoreEpisodes(observation string) {
	r.Confidence = pointer(95 * r.Episodes / (r.Episodes + 1))
	r.ConfidenceReason = fmt.Sprintf("Observed %d %s. Similar future arrivals are assumed.", r.Episodes, observation)
}

// Ceiling evidence is already continuous for five minutes. Discount the largest
// unobserved interval; densely sampled, fresh but constant values cannot earn a
// score because they never pass the ceiling rule.
func (r *Result) scoreReplicaWindow(window []Sample) {
	var gap int64
	for i := 1; i < len(window); i++ {
		gap = max(gap, window[i].At-window[i-1].At)
	}
	span := window[len(window)-1].At - window[0].At
	score := int(95 * (span - gap) / span)
	r.ConfidenceReason = fmt.Sprintf("%d observations supported one count over %s. The longest interval between observations was %s.", len(window), time.Duration(span)*time.Millisecond, time.Duration(gap)*time.Millisecond)
	if m := r.Config.CeilingMetric; m != nil && m.RabbitReady {
		// Cap the evidence at the Dashboard's Good tier: queue units are known
		// but the readings do not prove this worker pool's parallelism.
		score = min(score, 85)
		r.ConfidenceReason += " Parallel consumption by another worker is assumed."
	}
	r.Confidence = pointer(score)
}
