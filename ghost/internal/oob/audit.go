// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package oob

import (
	"context"
	"strconv"

	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
)

// ledgerSink is the subset of audit.Ledger the sealer needs.
type ledgerSink interface {
	Append(ctx context.Context, e audit.Event) (audit.Entry, error)
}

// LedgerSealer seals each recorded interaction into an append-only audit
// ledger before it is served, so the proof is tamper-evident (no erasing
// traces). It records only content-free metadata (§13): never a body.
type LedgerSealer struct {
	ledger ledgerSink
	actor  string
}

// NewLedgerSealer builds a sealer writing to the given ledger. actor labels the
// origin of the event (e.g. "oob-collector").
func NewLedgerSealer(l audit.Ledger, actor string) *LedgerSealer {
	if actor == "" {
		actor = "oob-collector"
	}
	return &LedgerSealer{ledger: l, actor: actor}
}

var _ Sealer = (*LedgerSealer)(nil)

// Seal appends one content-free interaction event. A failure means the
// interaction is not stored and the receiver stays silent (fail closed).
func (s *LedgerSealer) Seal(in Interaction) error {
	_, err := s.ledger.Append(context.Background(), audit.Event{
		Time:  in.At,
		Actor: s.actor,
		Kind:  "oob.interaction",
		Data: map[string]string{
			"token":        in.Token,
			"protocol":     string(in.Protocol),
			"source":       in.Source,
			"name":         in.Name,
			"path":         in.Path,
			"body_present": strconv.FormatBool(in.BodyPresent),
			"body_bytes":   strconv.Itoa(in.BodyBytes),
		},
	})
	return err
}
