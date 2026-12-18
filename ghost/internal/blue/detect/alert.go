// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package detect

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
)

// Alert is what a rule raises. Its text is fixed by the rule; the entity is
// a validated event field. Evidence lists the Seq of the events that made
// the rule fire (bounded), for the investigation.
type Alert struct {
	ID          string      `json:"id"`
	Rule        string      `json:"rule"`
	RuleVersion int         `json:"rule_version"`
	Title       string      `json:"title"`
	Severity    Severity    `json:"severity"`
	Org         string      `json:"org"`
	MandateID   string      `json:"mandate"`
	Entity      monitor.Key `json:"entity"`
	Count       int         `json:"count"`
	Evidence    []uint64    `json:"evidence"`
	FirstSeen   time.Time   `json:"first_seen"`
	LastSeen    time.Time   `json:"last_seen"`
	Attack      []string    `json:"attack,omitempty"` // MITRE ATT&CK techniques of the rule
	// Matched is, for an indicator rule, the field found in the list (not
	// its value: the evidence events carry it).
	Matched Field `json:"matched,omitempty"`
	// Measure, Volume and Usual describe a measuring spike (E4): what was
	// added up, how much in the alert's bucket, and the usual amount (the
	// baseline mean) it is compared with.
	Measure string `json:"measure,omitempty"`
	Volume  uint64 `json:"volume,omitempty"`
	Usual   uint64 `json:"usual,omitempty"`
}

// MaxEvidence bounds the event numbers an alert carries: the first ones and
// the last one are kept.
const MaxEvidence = 64

// JournalAlert is the ledger kind of an alert.
const JournalAlert = "blue.alert"

// alertID is deterministic: the same input stream raises the same IDs.
func alertID(rule string, version int, k monitor.Key, lastSeq uint64) string {
	h := sha256.New()
	for _, s := range []string{rule, strconv.Itoa(version), k.Org, string(k.Kind), k.Value, strconv.FormatUint(lastSeq, 10)} {
		h.Write([]byte(strconv.Itoa(len(s))))
		h.Write([]byte{':'})
		h.Write([]byte(s))
	}
	return hex.EncodeToString(h.Sum(nil))[:32]
}

// journalData is what the ledger keeps of an alert: never the entity value
// (only its digest) nor any event content (§6.1).
func (a Alert) journalData() map[string]string {
	d := sha256.Sum256([]byte(a.Entity.Value))
	data := map[string]string{
		"alert": a.ID, "rule": a.Rule, "rule_version": strconv.Itoa(a.RuleVersion),
		"severity": a.Severity.String(), "org": a.Org,
		"entity_kind": string(a.Entity.Kind), "entity_digest": hex.EncodeToString(d[:]),
		"count": strconv.Itoa(a.Count),
	}
	if !a.LastSeen.IsZero() {
		// Reception time of the event that completed the rule: the
		// detection delay is measured from it (report timings).
		data["last_seen"] = a.LastSeen.UTC().Format(time.RFC3339Nano)
	}
	if a.Matched != "" {
		data["matched"] = string(a.Matched)
	}
	if a.Measure != "" {
		data["measure"] = a.Measure
		data["volume"] = strconv.FormatUint(a.Volume, 10)
		data["usual"] = strconv.FormatUint(a.Usual, 10)
	}
	if len(a.Attack) > 0 {
		data["attack"] = strings.Join(a.Attack, ",")
	}
	if n := len(a.Evidence); n > 0 {
		data["first_seq"] = strconv.FormatUint(a.Evidence[0], 10)
		data["last_seq"] = strconv.FormatUint(a.Evidence[n-1], 10)
	}
	return data
}

// Emitter delivers journaled alerts (a console, a ticketing system, a
// paging service, later). Emit must not block for long.
type Emitter interface {
	Emit(ctx context.Context, a Alert) error
}

// Store keeps the most recent alerts in memory, bounded. It is an Emitter.
type Store struct {
	mu   sync.Mutex
	max  int
	list []Alert // oldest first
}

// NewStore keeps at most max alerts (default 1000).
func NewStore(max int) *Store {
	if max <= 0 {
		max = 1000
	}
	return &Store{max: max}
}

// Emit records a.
func (s *Store) Emit(_ context.Context, a Alert) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.list = append(s.list, a)
	if over := len(s.list) - s.max; over > 0 {
		s.list = append([]Alert(nil), s.list[over:]...)
	}
	return nil
}

// List returns up to limit alerts of at least min severity, newest first.
func (s *Store) List(min Severity, limit int) []Alert {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []Alert{}
	for i := len(s.list) - 1; i >= 0 && (limit <= 0 || len(out) < limit); i-- {
		if s.list[i].Severity >= min {
			a := s.list[i]
			a.Evidence = append([]uint64(nil), a.Evidence...)
			out = append(out, a)
		}
	}
	return out
}

// Get returns the alert with id, if still kept.
func (s *Store) Get(id string) (Alert, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, a := range s.list {
		if a.ID == id {
			a.Evidence = append([]uint64(nil), a.Evidence...)
			return a, true
		}
	}
	return Alert{}, false
}
