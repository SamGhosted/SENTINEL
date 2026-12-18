// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package monitor

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// encoding/json matches field names case-insensitively (with Unicode
// folding): "HOST" or "hoſt" would fill Host after "host", so two
// readers of one record would see two events. Only the exact keys of the
// format are accepted.
func TestDecodeRefusesCaseFoldedKeys(t *testing.T) {
	base := `{"time":"2026-11-05T10:00:00Z","kind":"auth","action":"login","host":"web-1.example.test"`
	for _, extra := range []string{
		`,"HOST":"198.51.100.1"}`,
		`,"Host":"198.51.100.1"}`,
		`,"ho` + "ſ" + `t":"198.51.100.1"}`, // long s folds to s
		`,"Attrs":{"a":"1","a":"2"}}`,       // escaped the repeated-key check
		`,"Kind":"file"}`,
	} {
		_, err := Decode([]byte(base+extra), t0, Limits{}.WithDefaults())
		if err == nil {
			t.Fatalf("accepted %s", extra)
		}
	}
	// A key spelled with a JSON escape is still the same key for every
	// reader: it is accepted only once.
	if _, err := Decode([]byte(base+`,"host":"web-1.example.test"}`), t0, Limits{}.WithDefaults()); ReasonOf(err) != ReasonDuplicateKey {
		t.Fatalf("escaped repeated key: %v", err)
	}
}

// Two faults in attrs must always give the same reason (map order).
func TestDecodeAttrReasonIsDeterministic(t *testing.T) {
	raw := []byte(`{"time":"2026-11-05T10:00:00Z","kind":"auth","action":"login","host":"h.example.test","attrs":{"BAD":"x","ok":"\u0001","z":"y","aa":"\u202e"}}`)
	first := ReasonOf(must(Decode(raw, t0, Limits{}.WithDefaults())))
	for i := 0; i < 200; i++ {
		if got := ReasonOf(must(Decode(raw, t0, Limits{}.WithDefaults()))); got != first {
			t.Fatalf("reason %q then %q", first, got)
		}
	}
}

func must(_ Event, err error) error { return err }

// Exclusions follow the decision point: a name covers its sub-domains, a
// range covers its addresses, an asset ID excludes that asset, and an
// exclusion that cannot be read makes the mandate unusable.
func TestScopeExclusionsMatchDecisionPoint(t *testing.T) {
	for _, tc := range []struct {
		excl string
		host string
	}{
		{"example.test", "web-1.example.test"}, // parent domain
		{"a-web", "web-1.example.test"},        // asset ID
		{"192.0.2.64/26", "192.0.2.70"},        // range
		{"a-net", "192.0.2.10"},                // asset ID of a range
		{"WEB-1.example.test.", "web-1.example.test"},
	} {
		r := newRig(t)
		m := r.mandates.m["m-1"]
		m.Exclusions = []string{tc.excl}
		r.mandates.m["m-1"] = m
		res, err := r.c.Ingest(ctx, "s-1", "agent", recs(rec(tc.host)))
		if err != nil {
			t.Fatal(err)
		}
		if res.Accepted != 0 || res.Rejected[ReasonExcluded] != 1 {
			t.Fatalf("exclusion %q, host %q: %+v", tc.excl, tc.host, res)
		}
	}
	r := newRig(t)
	m := r.mandates.m["m-1"]
	m.Exclusions = []string{"bad identifier"}
	r.mandates.m["m-1"] = m
	if _, err := r.c.Ingest(ctx, "s-1", "agent", recs(rec("web-1.example.test"))); !errors.Is(err, ErrMandateInactive) {
		t.Fatalf("unreadable exclusion: %v", err)
	}
	if r.sink.len() != 0 || r.journal.last(t).Kind != JournalIngestRefused {
		t.Fatal("unreadable exclusion must refuse the batch, journaled")
	}
}

// The memory of the correlator is bounded in bytes, not only in references:
// large events (long messages, many attributes) cannot exhaust memory.
func TestCorrelatorBoundsBytes(t *testing.T) {
	c := newCorrelator(t, CorrelatorConfig{MaxBytes: 64 << 10})
	attrs := map[string]string{}
	for i := 0; i < 32; i++ {
		attrs[fmt.Sprintf("k%02d", i)] = strings.Repeat("v", 256)
	}
	for i := 0; i < 1000; i++ {
		e := ev("org-1", fmt.Sprintf("h%d", i), fmt.Sprintf("u%d", i), "198.51.100.7", t0.Add(time.Duration(i)*time.Millisecond))
		e.Message, e.Attrs = strings.Repeat("m", 2048), attrs
		c.Observe(e)
		if st := c.Stats(); st.Bytes > 64<<10 {
			t.Fatalf("after %d events: %+v", i+1, st)
		}
	}
	if st := c.Stats(); st.EvictedEntities == 0 || st.Bytes == 0 {
		t.Fatalf("%+v", c.Stats())
	}
	if _, err := NewCorrelator(CorrelatorConfig{MaxBytes: -1}); err == nil {
		t.Fatal("negative byte budget accepted")
	}
}

// Events returned by the correlator do not share their attributes with it.
func TestCorrelatorCopiesAttrs(t *testing.T) {
	c := newCorrelator(t, CorrelatorConfig{})
	e := ev("org-1", "h", "", "", t0)
	e.Attrs = map[string]string{"k": "v"}
	c.Observe(e)
	k := Key{"org-1", EntityHost, "h"}
	c.Recent(k, t0)[0].Attrs["k"] = "changed"
	if c.Recent(k, t0)[0].Attrs["k"] != "v" {
		t.Fatal("attributes shared")
	}
}
