// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package crosscheck

import (
	"context"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
)

// The decision point and the approval service see the same request the same
// way: neither panics, and when the request has a canonical digest the
// decision carries exactly that digest (zero otherwise), the one approvals
// are bound to.
func FuzzRequestDigestAgreement(f *testing.F) {
	f.Add("r1", "alice", targetRange, "rollback_plan", "restore", int64(1_800_000_000), 3)
	f.Add("r\xff", "bob", "a.org", "k", "\xfe", int64(253_402_300_800), 5) // year 10000
	f.Add("", "", "", "", "", int64(-62_167_219_201), 0)                   // year -1
	fx := newFixture(f)
	f.Fuzz(func(t *testing.T, id, who, tgt, k, v string, unix int64, level int) {
		req := model.ActionRequest{
			ID: id, MandateID: "m1", Engine: "net", Technique: "probe-L3", RequestedBy: who,
			Targets: []string{tgt}, Params: map[string]string{k: v}, Level: model.Level(level),
			CreatedAt: time.Unix(unix, 0).UTC(),
		}
		ctx := context.Background()
		d, _ := fx.pdp.Decide(ctx, req)
		want, err := req.CheckedDigest()
		if err != nil {
			want = [32]byte{}
		}
		if d.RequestDigest != want {
			t.Fatalf("decision digest %x, request digest %x (err %v)", d.RequestDigest, want, err)
		}
		if err != nil && d.Outcome != model.Deny {
			t.Fatalf("request without digest decided %v", d.Outcome)
		}
		if st, serr := fx.svc.Status(ctx, req); serr == nil && st.Digest != want {
			t.Fatalf("approval service digest %x, request digest %x", st.Digest, want)
		}
	})
}
