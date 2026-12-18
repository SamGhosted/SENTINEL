// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package audit

import (
	"encoding/json"
	"errors"
	"testing"
	"time"
)

// chainLedger journals two interleaved requests and checkpoints them.
func chainLedger(t *testing.T, checkpoint bool) (string, *Ed25519Signer) {
	t.Helper()
	dir := t.TempDir()
	s := newKey(t)
	l, err := OpenFileLedger(dir, Options{Signer: s, SegmentSize: 3})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	steps := []struct{ req, kind string }{
		{"a", "request.received"}, {"b", "request.received"}, {"a", "decision"},
		{"b", "decision"}, {"a", "execution.start"}, {"b", "request.denied"}, {"a", "execution.finish"},
	}
	for i, st := range steps {
		e := Event{Time: time.Date(2026, 1, 1, 0, 0, i, 0, time.UTC), Actor: "o", Kind: st.kind, MandateID: "m1", RequestID: st.req}
		if _, err := l.Append(ctx, e); err != nil {
			t.Fatal(err)
		}
		if checkpoint && i == 3 {
			if _, err := l.Checkpoint(ctx); err != nil {
				t.Fatal(err)
			}
		}
	}
	if checkpoint {
		if _, err := l.Checkpoint(ctx); err != nil {
			t.Fatal(err)
		}
	}
	return dir, s
}

func TestChainRoundTrip(t *testing.T) {
	dir, s := chainLedger(t, true)
	c, err := ProveRequest(dir, "a")
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	var back Chain
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	rep, err := VerifyChain(back, keys(s))
	if err != nil {
		t.Fatal(err)
	}
	if !rep.Complete || len(rep.Steps) != 4 || rep.MandateID != "m1" || rep.Steps[3] != "execution.finish" {
		t.Fatalf("%+v", rep)
	}
	if _, err := VerifyChain(back, keys(newKey(t))); !errors.Is(err, ErrInvalid) {
		t.Fatal("wrong key accepted")
	}
}

func TestChainTamperingDetected(t *testing.T) {
	dir, s := chainLedger(t, true)
	c, err := ProveRequest(dir, "a")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := ProveRequest(dir, "b")

	edited := c
	edited.Proofs = append([]InclusionProof(nil), c.Proofs...)
	edited.Proofs[2].Entry.Event.Kind = "execution.finish"
	mix := c
	mix.Proofs = append(append([]InclusionProof(nil), c.Proofs[:3]...), b.Proofs[2])
	swap := c
	swap.Proofs = []InclusionProof{c.Proofs[1], c.Proofs[0]}
	for name, bad := range map[string]Chain{"edited": edited, "mixed": mix, "reordered": swap} {
		if _, err := VerifyChain(bad, keys(s)); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s chain accepted: %v", name, err)
		}
	}

	// Dropping the last step is detected as an incomplete chain.
	short := c
	short.Proofs = c.Proofs[:3]
	if rep, err := VerifyChain(short, keys(s)); err != nil || rep.Complete {
		t.Fatalf("truncated chain reported complete: %+v %v", rep, err)
	}
}

func TestChainRequiresCheckpoints(t *testing.T) {
	dir, _ := chainLedger(t, false)
	if _, err := ProveRequest(dir, "a"); !errors.Is(err, ErrNotCheckpointed) {
		t.Fatal(err)
	}
	dir, _ = chainLedger(t, true)
	if _, err := ProveRequest(dir, "zzz"); err == nil {
		t.Fatal("chain for unknown request")
	}
}
