// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package monitor

import (
	"strings"
	"testing"
)

func TestQuarantineKeepsFormRefusalsWithExcerpt(t *testing.T) {
	r := newRig(t)
	bad := []byte("{\"time\":\"x\u202e\x1b[31m\"}")
	if _, err := r.c.Ingest(ctx, "s-1", "agent-1", recs(bad, rec("web-1.example.test"))); err != nil {
		t.Fatal(err)
	}
	q, ok := r.c.Quarantine("s-1")
	if !ok || q.Org != "org-1" || q.Mandate != "m-1" || len(q.Records) != 1 {
		t.Fatalf("%+v", q)
	}
	e := q.Records[0]
	if e.Size != len(bad) || len(e.Digest) != 64 || e.Excerpt == "" || !e.At.Equal(t0) {
		t.Fatalf("%+v", e)
	}
	// Escaped: no control or bidirectional character reaches a terminal.
	for _, c := range e.Excerpt {
		if c < 0x20 || c > 0x7e {
			t.Fatalf("unescaped %q in %s", c, e.Excerpt)
		}
	}
}

func TestQuarantineNeverStoresOutOfScopeContent(t *testing.T) {
	r := newRig(t)
	secret := rec("db.example.test", `"user":"someone-else"`)
	if _, err := r.c.Ingest(ctx, "s-1", "agent-1", recs(secret, rec("192.0.2.66"))); err != nil {
		t.Fatal(err)
	}
	q, _ := r.c.Quarantine("s-1")
	if len(q.Records) != 2 {
		t.Fatalf("%+v", q)
	}
	for _, e := range q.Records {
		if e.Excerpt != "" || (e.Reason != ReasonOutOfScope && e.Reason != ReasonExcluded) {
			t.Fatalf("out-of-scope content kept: %+v", e)
		}
	}
}

func TestQuarantineSkipsFloodsAndReplaysAndIsBounded(t *testing.T) {
	r := newRig(t)
	dup := rec("web-1.example.test", `"id":"e1"`)
	if _, err := r.c.Ingest(ctx, "s-1", "agent-1", recs(dup, dup)); err != nil {
		t.Fatal(err)
	}
	if q, _ := r.c.Quarantine("s-1"); len(q.Records) != 0 {
		t.Fatalf("duplicate kept: %+v", q)
	}
	var many [][]byte
	for i := 0; i < DefaultQuarantineSize+10; i++ {
		many = append(many, []byte("not json "+strings.Repeat("x", i)))
	}
	if _, err := r.c.Ingest(ctx, "s-1", "agent-1", many); err != nil {
		t.Fatal(err)
	}
	q, _ := r.c.Quarantine("s-1")
	if len(q.Records) != DefaultQuarantineSize {
		t.Fatalf("%d kept", len(q.Records))
	}
	// Oldest out: the last record sent is the last kept.
	if q.Records[len(q.Records)-1].Size != len(many[len(many)-1]) {
		t.Fatal("ring order")
	}
	if _, ok := r.c.Quarantine("nope"); ok {
		t.Fatal("unknown source")
	}
}

func TestQuarantineUpdatedOnlyOnceJournaled(t *testing.T) {
	r := newRig(t)
	r.journal.fail = errBoom
	if _, err := r.c.Ingest(ctx, "s-1", "agent-1", recs([]byte("nope"))); err == nil {
		t.Fatal("journal failure ignored")
	}
	if q, _ := r.c.Quarantine("s-1"); len(q.Records) != 0 {
		t.Fatalf("kept before journaling: %+v", q)
	}
}

func TestQuarantineExcerptBounded(t *testing.T) {
	raw := []byte(strings.Repeat("é", QuarantineExcerpt)) // 2 bytes each
	q, ok := quarantined(raw, ReasonMalformed, t0)
	if !ok || len(q.Excerpt) > 6*QuarantineExcerpt+2 || strings.Contains(q.Excerpt, `\xc3"`) {
		t.Fatalf("%d %s", len(q.Excerpt), q.Excerpt[len(q.Excerpt)-20:])
	}
	if _, err := NewCollector(Config{QuarantineSize: MaxQuarantineSize + 1}); err == nil {
		t.Fatal("bound")
	}
}
