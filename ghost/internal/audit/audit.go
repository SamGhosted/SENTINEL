// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package audit

import (
	"context"
	"time"
)

// Event is one audited fact. Sensitive data never goes here: store it in the
// evidence store and record only its digest (§6.1).
type Event struct {
	Time      time.Time         `json:"time"`
	Actor     string            `json:"actor"` // human, service or engine identity
	Kind      string            `json:"kind"`  // e.g. "decision", "approval", "execution.start"
	MandateID string            `json:"mandate_id"`
	RequestID string            `json:"request_id"`
	Data      map[string]string `json:"data,omitempty"`
}

// Entry is an Event once chained into the ledger.
type Entry struct {
	Seq      uint64
	PrevHash [32]byte
	Event    Event
	Hash     [32]byte
}

// Checkpoint is a signed Merkle root over a batch of entries, meant to be
// anchored outside GHOST (§6.2).
type Checkpoint struct {
	FirstSeq  uint64
	LastSeq   uint64
	Root      [32]byte
	KeyID     string
	Signature []byte
}

// Ledger is append-only by design: there is deliberately no update or delete.
// Callers must treat an Append error as "do not proceed" (fail closed, §5).
type Ledger interface {
	Append(ctx context.Context, e Event) (Entry, error)
	Checkpoint(ctx context.Context) (Checkpoint, error)
}

// Signer signs checkpoints. Development uses a software key or SoftHSM; a
// hardware module plugs in behind the same interface (decision D11).
type Signer interface {
	KeyID() string
	Sign(digest []byte) ([]byte, error)
}
