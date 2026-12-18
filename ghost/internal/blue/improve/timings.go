// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package improve

import (
	"sort"
	"strings"
	"time"
)

// Milestone is a moment in the life of an alert: acknowledged (a verdict or
// a case opened), contained (a response executed), recovered (its case
// closed).
type Milestone struct {
	Alert string
	At    time.Time
}

// Stat summarizes delays, in seconds. Without any measure, Count is 0 and
// the delays are -1.
type Stat struct {
	Count         int   `json:"count"`
	MedianSeconds int64 `json:"median_seconds"`
	P95Seconds    int64 `json:"p95_seconds"`
	MaxSeconds    int64 `json:"max_seconds"`
}

// Timings are the delays of the report (§10 of the November 2026 report):
//   - detect (MTTD): from the last event that completed the rule, as GHOST
//     received it, to the journaled alert;
//   - acknowledge (MTTA): from the alert to the first verdict or case;
//   - contain (MTTC): from the alert to the first executed response;
//   - recover (MTTR): from the alert to the closing of its case.
//
// Medians and 95th percentiles, never only an average: one slow incident
// must stay visible. GHOST's own alerts (rules "ghost.*": saturation, loss
// of visibility) are not in the detection delay, they have no source event.
type Timings struct {
	Detect           Stat            `json:"detect"`
	Acknowledge      Stat            `json:"acknowledge"`
	Contain          Stat            `json:"contain"`
	Recover          Stat            `json:"recover"`
	DetectBySeverity map[string]Stat `json:"detect_by_severity"`
	AckBySeverity    map[string]Stat `json:"acknowledge_by_severity"`
}

func stat(d []int64) Stat {
	if len(d) == 0 {
		return Stat{MedianSeconds: -1, P95Seconds: -1, MaxSeconds: -1}
	}
	sort.Slice(d, func(i, j int) bool { return d[i] < d[j] })
	p95 := (len(d)*95 + 99) / 100 // nearest rank
	return Stat{Count: len(d), MedianSeconds: d[(len(d)-1)/2], P95Seconds: d[p95-1], MaxSeconds: d[len(d)-1]}
}

// earliest keeps, per alert, the first milestone at or after the alert.
func earliest(ms []Milestone) map[string]time.Time {
	out := map[string]time.Time{}
	for _, m := range ms {
		if t, ok := out[m.Alert]; !ok || m.At.Before(t) {
			out[m.Alert] = m.At
		}
	}
	return out
}

// ComputeTimings measures the delays of alerts.
func ComputeTimings(alerts []AlertRecord, acks, contained, recovered []Milestone) Timings {
	ack, con, rec := earliest(acks), earliest(contained), earliest(recovered)
	var det, a, c, r []int64
	detSev, ackSev := map[string][]int64{}, map[string][]int64{}
	since := func(at time.Time, m map[string]time.Time, id string) (int64, bool) {
		t, ok := m[id]
		if !ok || t.Before(at) {
			return 0, false
		}
		return int64(t.Sub(at) / time.Second), true
	}
	for _, al := range alerts {
		if !al.LastEvent.IsZero() && !strings.HasPrefix(al.Rule, "ghost.") && !al.At.Before(al.LastEvent) {
			s := int64(al.At.Sub(al.LastEvent) / time.Second)
			det = append(det, s)
			detSev[al.Severity] = append(detSev[al.Severity], s)
		}
		if s, ok := since(al.At, ack, al.ID); ok {
			a = append(a, s)
			ackSev[al.Severity] = append(ackSev[al.Severity], s)
		}
		if s, ok := since(al.At, con, al.ID); ok {
			c = append(c, s)
		}
		if s, ok := since(al.At, rec, al.ID); ok {
			r = append(r, s)
		}
	}
	t := Timings{Detect: stat(det), Acknowledge: stat(a), Contain: stat(c), Recover: stat(r),
		DetectBySeverity: map[string]Stat{}, AckBySeverity: map[string]Stat{}}
	for k, v := range detSev {
		t.DetectBySeverity[k] = stat(v)
	}
	for k, v := range ackSev {
		t.AckBySeverity[k] = stat(v)
	}
	return t
}
