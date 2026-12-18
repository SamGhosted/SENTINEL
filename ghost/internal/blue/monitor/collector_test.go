// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package monitor

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/mandate"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
)

var ctx = context.Background()

func TestIngestAttributesInScopeHosts(t *testing.T) {
	r := newRig(t)
	res, err := r.c.Ingest(ctx, "s-1", "agent-1", recs(
		rec("web-1.example.test"),
		rec("WEB-1.EXAMPLE.TEST."), // same host, other spelling
		rec("192.0.2.10"),          // inside the declared range
		rec("::ffff:192.0.2.11"),   // mapped form of an address in the range
		rec("sub.web-1.example.test"),
		rec("example.test"),
		rec("198.51.100.1"),
		rec("192.0.2.66"),      // excluded by the mandate
		rec("db.example.test"), // asset of another organization
	))
	if err != nil {
		t.Fatal(err)
	}
	if res.Received != 9 || res.Accepted != 4 || res.Rejected[ReasonOutOfScope] != 4 || res.Rejected[ReasonExcluded] != 1 {
		t.Fatalf("%+v", res)
	}
	got := map[string]string{}
	for _, e := range r.sink.evs {
		got[e.Host] = e.AssetID
		if e.Org != "org-1" || e.MandateID != "m-1" || e.Source != "s-1" {
			t.Fatalf("binding: %+v", e)
		}
	}
	if got["web-1.example.test"] != "a-web" || got["192.0.2.10"] != "a-net" || got["192.0.2.11"] != "a-net" {
		t.Fatalf("attribution: %v", got)
	}
}

func TestIngestJournalsBeforeDispatch(t *testing.T) {
	r := newRig(t)
	seenAtJournal := -1
	r.journal.onCall = func() { seenAtJournal = r.sink.len() }
	res, err := r.c.Ingest(ctx, "s-1", "agent-1", recs(rec("web-1.example.test"), rec("nope.example.test")))
	if err != nil {
		t.Fatal(err)
	}
	if seenAtJournal != 0 || r.sink.len() != 1 {
		t.Fatalf("sink saw %d events at journal time, %d after", seenAtJournal, r.sink.len())
	}
	j := r.journal.last(t)
	if j.Kind != JournalIngest || j.Mandate != "m-1" || j.Actor != "agent-1" {
		t.Fatalf("%+v", j)
	}
	want := map[string]string{
		"source": "s-1", "org": "org-1", "received": "2", "accepted": "1", "digest": res.Digest,
		"first_seq": "1", "last_seq": "1", "rejected.out_of_scope": "1",
	}
	if len(j.Data) != len(want) {
		t.Fatalf("data %v", j.Data)
	}
	for k, v := range want {
		if j.Data[k] != v {
			t.Fatalf("data[%s] = %q, want %q", k, j.Data[k], v)
		}
	}
}

func TestIngestNeverJournalsContent(t *testing.T) {
	r := newRig(t)
	_, err := r.c.Ingest(ctx, "s-1", "agent-1", recs(rec("web-1.example.test", `"user":"secret-user"`, `"message":"secret-text"`)))
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range r.journal.last(t).Data {
		if strings.Contains(k+v, "secret") || strings.Contains(k+v, "web-1") {
			t.Fatalf("content in the ledger: %s=%s", k, v)
		}
	}
}

func TestIngestFailsClosedWhenJournalFails(t *testing.T) {
	r := newRig(t, SourceSpec{ID: "s-1", Org: "org-1", MandateID: "m-1", RatePerSecond: 1, Burst: 2})
	r.journal.fail = errBoom
	batch := recs(rec("web-1.example.test", `"id":"e1"`), rec("web-1.example.test", `"id":"e2"`))
	if _, err := r.c.Ingest(ctx, "s-1", "a", batch); !errors.Is(err, errBoom) {
		t.Fatalf("err %v", err)
	}
	if r.sink.len() != 0 {
		t.Fatal("events dispatched without a journal entry")
	}
	if st := r.c.Stats()[0]; st.Batches != 0 || st.Received != 0 {
		t.Fatalf("stats committed: %+v", st)
	}
	// Nothing was committed: same batch again, same clock, all accepted
	// (budget not spent, IDs not remembered, numbering from 1).
	r.journal.fail = nil
	res, err := r.c.Ingest(ctx, "s-1", "a", batch)
	if err != nil || res.Accepted != 2 || res.FirstSeq != 1 {
		t.Fatalf("%+v %v", res, err)
	}
}

func TestIngestBatchRefusals(t *testing.T) {
	cases := []struct {
		name  string
		setup func(*rig)
		src   string
		want  error
	}{
		{"unknown source", nil, "s-9", ErrUnknownSource},
		{"unknown mandate", func(r *rig) { delete(r.mandates.m, "m-1") }, "s-1", ErrMandateInactive},
		{"unsigned mandate", func(r *rig) { r.mandates.err = mandate.ErrNoValidSignature }, "s-1", ErrMandateInactive},
		{"other organization", func(r *rig) { m := r.mandates.m["m-1"]; m.OrgID = "org-2"; r.mandates.m["m-1"] = m }, "s-1", ErrMandateInactive},
		{"not yet valid", func(r *rig) { m := r.mandates.m["m-1"]; m.NotBefore = t0.Add(time.Minute); r.mandates.m["m-1"] = m }, "s-1", ErrMandateInactive},
		{"expired", func(r *rig) { r.clock.Add(25 * time.Hour) }, "s-1", ErrMandateInactive},
		{"suspended", func(r *rig) { m := r.mandates.m["m-1"]; m.Suspended = true; r.mandates.m["m-1"] = m }, "s-1", ErrMandateInactive},
		{"invalid level", func(r *rig) { m := r.mandates.m["m-1"]; m.MaxLevel = 0; r.mandates.m["m-1"] = m }, "s-1", ErrMandateInactive},
		{"kill switch", func(r *rig) { r.kill.on["org-1"] = true }, "s-1", ErrStopped},
		{"instance kill switch", func(r *rig) { r.kill.on[policy.GlobalKillSwitch] = true }, "s-1", ErrStopped},
		{"kill switch unreadable", func(r *rig) { r.kill.err = errBoom }, "s-1", ErrStore},
		{"mandate store down", func(r *rig) { r.mandates.err = errBoom }, "s-1", ErrStore},
		{"asset store down", func(r *rig) { r.assets.err = errBoom }, "s-1", ErrStore},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			if c.setup != nil {
				c.setup(r)
			}
			_, err := r.c.Ingest(ctx, c.src, "agent-1", recs(rec("web-1.example.test")))
			if !errors.Is(err, c.want) {
				t.Fatalf("err %v, want %v", err, c.want)
			}
			if r.sink.len() != 0 {
				t.Fatal("events dispatched")
			}
			j := r.journal.last(t)
			if j.Kind != JournalIngestRefused || j.Data["reason"] != c.want.Error() || strings.Contains(j.Data["reason"], "boom") {
				t.Fatalf("%+v", j)
			}
		})
	}
}

func TestIngestRefusalJournalsOnlyValidSourceIDs(t *testing.T) {
	r := newRig(t)
	_, err := r.c.Ingest(ctx, "../evil\nline", "a", recs(rec("web-1.example.test")))
	if !errors.Is(err, ErrUnknownSource) {
		t.Fatal(err)
	}
	if j := r.journal.last(t); j.Data["source"] != "(invalid)" || j.Mandate != "" {
		t.Fatalf("%+v", j)
	}
}

func TestIngestRefusalNotJournaled(t *testing.T) {
	r := newRig(t)
	r.kill.on["org-1"] = true
	r.journal.fail = errBoom
	_, err := r.c.Ingest(ctx, "s-1", "a", recs(rec("web-1.example.test")))
	if !errors.Is(err, ErrStopped) || !errors.Is(err, ErrRefusalNotJournaled) || !errors.Is(err, errBoom) {
		t.Fatalf("err %v", err)
	}
}

func TestIngestBatchTooLarge(t *testing.T) {
	r := newRig(t)
	c, err := NewCollector(Config{Clock: r.clock, Mandates: r.mandates, Assets: r.assets, Kill: r.kill,
		Journal: r.journal.fn, Sinks: []Sink{r.sink}, MaxBatch: 2, Sources: []SourceSpec{{ID: "s-1", Org: "org-1", MandateID: "m-1"}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Ingest(ctx, "s-1", "a", recs(rec("web-1.example.test"), rec("web-1.example.test"), rec("web-1.example.test"))); !errors.Is(err, ErrBatchTooLarge) {
		t.Fatal(err)
	}
	if st := c.Stats()[0]; st.BatchesRefused != 1 || st.Received != 0 {
		t.Fatalf("%+v", st)
	}
}

func TestIngestDropsReplays(t *testing.T) {
	r := newRig(t)
	res, err := r.c.Ingest(ctx, "s-1", "a", recs(
		rec("web-1.example.test", `"id":"e1"`), rec("web-1.example.test", `"id":"e1"`), // within the batch
		rec("web-1.example.test"), rec("web-1.example.test"), // no ID: never deduplicated
	))
	if err != nil || res.Accepted != 3 || res.Rejected[ReasonDuplicate] != 1 {
		t.Fatalf("%+v %v", res, err)
	}
	res, err = r.c.Ingest(ctx, "s-1", "a", recs(rec("web-1.example.test", `"id":"e1"`), rec("web-1.example.test", `"id":"e2"`)))
	if err != nil || res.Accepted != 1 || res.Rejected[ReasonDuplicate] != 1 {
		t.Fatalf("%+v %v", res, err)
	}
}

func TestIngestDedupMemoryIsBounded(t *testing.T) {
	r := newRig(t)
	c, err := NewCollector(Config{Clock: r.clock, Mandates: r.mandates, Assets: r.assets, Kill: r.kill,
		Journal: r.journal.fn, DedupSize: 2, Sources: []SourceSpec{{ID: "s-1", Org: "org-1", MandateID: "m-1"}}})
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"e1", "e2", "e3"} {
		if _, err := c.Ingest(ctx, "s-1", "a", recs(rec("web-1.example.test", `"id":"`+id+`"`))); err != nil {
			t.Fatal(err)
		}
	}
	// e1 was evicted (oldest), e3 is remembered.
	res, _ := c.Ingest(ctx, "s-1", "a", recs(rec("web-1.example.test", `"id":"e1"`), rec("web-1.example.test", `"id":"e3"`)))
	if res.Accepted != 1 || res.Rejected[ReasonDuplicate] != 1 {
		t.Fatalf("%+v", res)
	}
}

func TestIngestRateLimit(t *testing.T) {
	r := newRig(t, SourceSpec{ID: "s-1", Org: "org-1", MandateID: "m-1", RatePerSecond: 1, Burst: 3})
	five := recs(rec("web-1.example.test"), rec("web-1.example.test"), rec("web-1.example.test"), rec("web-1.example.test"), rec("web-1.example.test"))
	res, err := r.c.Ingest(ctx, "s-1", "a", five)
	if err != nil || res.Accepted != 3 || res.Rejected[ReasonRateLimited] != 2 {
		t.Fatalf("%+v %v", res, err)
	}
	// Refused records spend budget too: a flood of junk is not decoded.
	r.clock.Add(2 * time.Second)
	res, _ = r.c.Ingest(ctx, "s-1", "a", recs([]byte("junk"), rec("web-1.example.test"), rec("web-1.example.test")))
	if res.Accepted != 1 || res.Rejected[ReasonMalformed] != 1 || res.Rejected[ReasonRateLimited] != 1 {
		t.Fatalf("%+v", res)
	}
	// The budget refills up to the burst only.
	r.clock.Add(time.Hour)
	res, _ = r.c.Ingest(ctx, "s-1", "a", five)
	if res.Accepted != 3 {
		t.Fatalf("%+v", res)
	}
}

func TestIngestSequenceAndStats(t *testing.T) {
	r := newRig(t)
	for i := 0; i < 3; i++ {
		if _, err := r.c.Ingest(ctx, "s-1", "a", recs(rec("web-1.example.test"), rec("x.example.test"), rec("192.0.2.1"))); err != nil {
			t.Fatal(err)
		}
	}
	for i, e := range r.sink.evs {
		if e.Seq != uint64(i+1) {
			t.Fatalf("seq %d at %d", e.Seq, i)
		}
	}
	st := r.c.Stats()
	if len(st) != 1 || st[0].Batches != 3 || st[0].Received != 9 || st[0].Accepted != 6 || st[0].Rejected[ReasonOutOfScope] != 3 {
		t.Fatalf("%+v", st)
	}
	st[0].Rejected[ReasonOutOfScope] = 99 // a copy
	if r.c.Stats()[0].Rejected[ReasonOutOfScope] != 3 {
		t.Fatal("Stats leaked its map")
	}
}

func TestNewCollectorChecksConfig(t *testing.T) {
	r := newRig(t)
	base := Config{Clock: r.clock, Mandates: r.mandates, Assets: r.assets, Kill: r.kill, Journal: r.journal.fn}
	bad := []func(*Config){
		func(c *Config) { c.Clock = nil },
		func(c *Config) { c.Mandates = nil },
		func(c *Config) { c.Assets = nil },
		func(c *Config) { c.Kill = nil },
		func(c *Config) { c.Journal = nil },
		func(c *Config) { c.MaxBatch = MaxBatchCeiling + 1 },
		func(c *Config) { c.DedupSize = -1 },
		func(c *Config) { c.Limits.MaxAge = MaxAgeCeiling * 2 },
		func(c *Config) {
			c.Sources = []SourceSpec{{ID: "s", Org: "o", MandateID: "m"}, {ID: "s", Org: "o", MandateID: "m"}}
		},
		func(c *Config) { c.Sources = []SourceSpec{{ID: "bad id", Org: "o", MandateID: "m"}} },
		func(c *Config) { c.Sources = []SourceSpec{{ID: "s", Org: "", MandateID: "m"}} },
		func(c *Config) {
			c.Sources = []SourceSpec{{ID: "s", Org: "o", MandateID: "m", RatePerSecond: MaxRatePerSecond + 1}}
		},
		func(c *Config) { c.Sources = []SourceSpec{{ID: "s", Org: "o", MandateID: "m", Burst: -1}} },
	}
	for i, f := range bad {
		cfg := base
		f(&cfg)
		if _, err := NewCollector(cfg); err == nil {
			t.Fatalf("case %d accepted", i)
		}
	}
}

func TestRunSimulatedSource(t *testing.T) {
	r := newRig(t)
	src := NewSliceSource("s-1",
		recs(rec("web-1.example.test"), rec("192.0.2.5")),
		recs(rec("web-1.example.test")),
	)
	if err := r.c.Run(ctx, src); err != nil {
		t.Fatal(err)
	}
	if r.sink.len() != 3 || r.journal.last(t).Actor != "source:s-1" {
		t.Fatalf("%d %+v", r.sink.len(), r.journal.last(t))
	}
	if _, err := src.Next(ctx); !errors.Is(err, io.EOF) {
		t.Fatal(err)
	}
}

// mandateFlip suspends the mandate after the first batch.
type flipSource struct {
	*SliceSource
	after func()
	n     int
}

func (f *flipSource) Next(ctx context.Context) ([][]byte, error) {
	if f.n == 1 {
		f.after()
	}
	f.n++
	return f.SliceSource.Next(ctx)
}

func TestRunKeepsGoingThroughRefusedBatches(t *testing.T) {
	r := newRig(t)
	src := &flipSource{SliceSource: NewSliceSource("s-1", recs(rec("web-1.example.test")), recs(rec("web-1.example.test")), recs(rec("web-1.example.test"))),
		after: func() { r.kill.on["org-1"] = true }}
	if err := r.c.Run(ctx, src); err != nil {
		t.Fatal(err)
	}
	if r.sink.len() != 1 {
		t.Fatalf("%d events processed after the stop", r.sink.len())
	}
	if st := r.c.Stats()[0]; st.Batches != 1 || st.BatchesRefused != 2 {
		t.Fatalf("%+v", st)
	}
}

func TestRunStopsOnFailures(t *testing.T) {
	r := newRig(t)
	r.mandates.err = errBoom
	if err := r.c.Run(ctx, NewSliceSource("s-1", recs(rec("web-1.example.test")))); !errors.Is(err, ErrStore) {
		t.Fatalf("store failure: %v", err)
	}
	r = newRig(t)
	if err := r.c.Run(ctx, NewSliceSource("s-unknown", recs(rec("web-1.example.test")))); !errors.Is(err, ErrUnknownSource) {
		t.Fatalf("undeclared source: %v", err)
	}
	r = newRig(t)
	r.kill.on["org-1"] = true
	r.journal.fail = errBoom
	if err := r.c.Run(ctx, NewSliceSource("s-1", recs(rec("web-1.example.test")))); !errors.Is(err, ErrRefusalNotJournaled) {
		t.Fatalf("unjournaled refusal: %v", err)
	}
	r = newRig(t)
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if err := r.c.Run(cctx, NewSliceSource("s-1", recs(rec("web-1.example.test")))); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled: %v", err)
	}
}

func TestScopeIgnoresInconsistentAssets(t *testing.T) {
	r := newRig(t)
	// An asset store returning another ID, or an asset whose identifier
	// does not normalize, never puts anything in scope.
	r.assets.a["a-web"] = model.Asset{ID: "a-other", OrgID: "org-1", Kind: model.AssetHost, Identifier: "web-1.example.test"}
	r.assets.a["a-net"] = model.Asset{ID: "a-net", OrgID: "org-1", Kind: model.AssetIPRange, Identifier: "192.0.2.5/24"}
	res, err := r.c.Ingest(ctx, "s-1", "a", recs(rec("web-1.example.test"), rec("192.0.2.10")))
	if err != nil || res.Accepted != 0 || res.Rejected[ReasonOutOfScope] != 2 {
		t.Fatalf("%+v %v", res, err)
	}
}

func TestBatchDigestSeparatesRecords(t *testing.T) {
	if batchDigest(recs([]byte("ab"), []byte("c"))) == batchDigest(recs([]byte("a"), []byte("bc"))) {
		t.Fatal("digest ignores record boundaries")
	}
}

type fakeStore struct {
	got  []Event
	fail error
	saw  int // sink events at Append time
	sink *recSink
}

func (f *fakeStore) Append(_ context.Context, evs []Event) error {
	f.saw = f.sink.len()
	if f.fail != nil {
		return f.fail
	}
	f.got = append(f.got, evs...)
	return nil
}

func TestIngestStoresAfterJournalBeforeSinks(t *testing.T) {
	r := newRig(t)
	st := &fakeStore{sink: r.sink}
	c, err := NewCollector(Config{Clock: r.clock, Mandates: r.mandates, Assets: r.assets, Kill: r.kill,
		Journal: r.journal.fn, Sinks: []Sink{r.sink}, Store: st, StartSeq: 41,
		Sources: []SourceSpec{{ID: "s-1", Org: "org-1", MandateID: "m-1"}}})
	if err != nil {
		t.Fatal(err)
	}
	res, err := c.Ingest(ctx, "s-1", "a", recs(rec("web-1.example.test"), rec("192.0.2.9"), rec("nope.example.test")))
	if err != nil || res.FirstSeq != 42 || res.LastSeq != 43 {
		t.Fatalf("%+v %v", res, err)
	}
	if len(st.got) != 2 || st.got[0].Seq != 42 || st.got[1].Seq != 43 || st.saw != 0 || r.sink.len() != 2 {
		t.Fatalf("stored %+v, sinks saw %d before the store", st.got, st.saw)
	}
	if r.sink.evs[1].Seq != 43 {
		t.Fatal("sink numbering")
	}
}

func TestIngestNotStoredIsNotProcessed(t *testing.T) {
	r := newRig(t, SourceSpec{ID: "s-1", Org: "org-1", MandateID: "m-1", RatePerSecond: 1, Burst: 2})
	st := &fakeStore{sink: r.sink, fail: errBoom}
	c, _ := NewCollector(Config{Clock: r.clock, Mandates: r.mandates, Assets: r.assets, Kill: r.kill,
		Journal: r.journal.fn, Sinks: []Sink{r.sink}, Store: st,
		Sources: []SourceSpec{{ID: "s-1", Org: "org-1", MandateID: "m-1", RatePerSecond: 1, Burst: 2}}})
	batch := recs(rec("web-1.example.test", `"id":"e1"`), rec("web-1.example.test", `"id":"e2"`))
	if _, err := c.Ingest(ctx, "s-1", "a", batch); !errors.Is(err, ErrNotStored) || !errors.Is(err, errBoom) {
		t.Fatal(err)
	}
	if r.sink.len() != 0 || c.Stats()[0].Batches != 0 || r.journal.last(t).Kind != JournalIngestUnstored {
		t.Fatal("unstored batch processed or not journaled")
	}
	st.fail = nil
	res, err := c.Ingest(ctx, "s-1", "a", batch)
	if err != nil || res.Accepted != 2 || res.FirstSeq != 1 || len(st.got) != 2 {
		t.Fatalf("redelivery: %+v %v", res, err)
	}
}
