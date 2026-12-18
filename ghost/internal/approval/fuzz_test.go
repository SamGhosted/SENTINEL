// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package approval

import (
	"context"
	"sync"
	"testing"

	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
)

// Whatever the spelling of the approver and of the signer, a stored approval
// is never the requester's, its identity is canonical, and the signer it
// carries is the approver.
func FuzzApproveIdentity(f *testing.F) {
	for _, s := range [][2]string{{"bob", ""}, {"BOB", "bob"}, {" alice ", ""}, {"Alice", "alice"},
		{"bob", "carol"}, {"b\u200bob", "bob"}, {"dave", " DAVE"}, {"", ""}} {
		f.Add(s[0], s[1])
	}
	f.Fuzz(func(t *testing.T, approver, signer string) {
		fx := newFx(t)
		r := req(model.L4)
		requester, _ := policy.NormalizeSubject(r.RequestedBy)
		a, err := fx.svc.Approve(context.Background(), r, approver, model.Signature{Signer: signer})
		if err != nil {
			if len(fx.ledger.events) != 0 {
				t.Fatalf("refused approval was journaled: %v", err)
			}
			return
		}
		who, ok := policy.NormalizeSubject(approver)
		if !ok || a.Approver != who || who == requester {
			t.Fatalf("approval by %q stored as %q (requester %q)", approver, a.Approver, requester)
		}
		if signer != "" {
			if s, _ := policy.NormalizeSubject(signer); s != who {
				t.Fatalf("signature of %q accepted for %q", signer, who)
			}
		}
		if st := fx.status(r); st.Granted != 1 || len(fx.ledger.events) != 1 {
			t.Fatalf("status %+v, %d events", st, len(fx.ledger.events))
		}
	})
}

// Two service instances sharing one store stand for two processes: the store
// alone must keep refusals final and approvals unique.
func TestTwoProcessesShareStore(t *testing.T) {
	ctx := context.Background()
	for i := 0; i < 50; i++ {
		f := newFx(t)
		svc2, err := New(f.svc.cfg)
		if err != nil {
			t.Fatal(err)
		}
		r := req(model.L4)
		var wg sync.WaitGroup
		wg.Add(3)
		go func() { defer wg.Done(); _, _ = f.svc.Approve(ctx, r, "bob", model.Signature{}) }()
		go func() { defer wg.Done(); _, _ = svc2.Approve(ctx, r, "bob", model.Signature{}) }()
		go func() { defer wg.Done(); _ = svc2.Refuse(ctx, r, "carol", "no") }()
		wg.Wait()
		list, _ := f.mem.Approvals(ctx, r.Digest())
		for _, a := range list {
			if live(a, t0) {
				t.Fatalf("live approval after a refusal: %+v", a)
			}
		}
		if st := f.status(r); !st.Refused || st.Granted != 0 || st.Satisfied {
			t.Fatalf("iteration %d: %+v", i, st)
		}
	}
}
