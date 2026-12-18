// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package ctl

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/metrics"
)

// E4: the traffic of an internal address becomes a series; reading it is
// journaled and limited to its organization; the series is rebuilt from
// the store after a restart.
func TestBlueSeries(t *testing.T) {
	r := rigBlue(t, []string{"red", "blue"}, oneSource)
	r.patchWorld(func(_, b map[string]any) {
		b["analysts"] = []map[string]any{{"subject": "ana-acme", "orgs": []string{"acme"}}, {"subject": "ana-other", "orgs": []string{"other"}}}
	})
	s := startWith(t, r, nil)
	flow := func(bytes string) json.RawMessage {
		return r.event("network", "conn.open", "success", `"src_ip":"10.0.0.5"`, `"dst_ip":"198.51.100.7"`, `"dst_port":443`, `"attrs":{"bytes":"`+bytes+`"}`)
	}
	if _, err := r.ingestFull(s, "f", flow("1000"), flow("500")); err != nil {
		t.Fatal(err)
	}
	from := r.clock.Now().Truncate(time.Hour)
	q := metrics.Query{Key: metrics.Key{Org: "acme", Entity: "10.0.0.5", Metric: metrics.BytesInternet}, Resolution: metrics.Hour, From: from, To: from.Add(time.Hour)}
	read := func(s *Server, who string) (metrics.Result, error) {
		raw, err := r.op(s, OpBlueSeries, who, q)
		var res metrics.Result
		if err == nil {
			err = json.Unmarshal(raw, &res)
		}
		return res, err
	}
	res, err := read(s, "ana-acme")
	if err != nil || len(res.Points) != 1 || res.Points[0].Value != 1500 {
		t.Fatalf("%+v %v", res, err)
	}
	if !r.ledgerHas(s, JournalSeriesRead) {
		t.Fatal("reading not journaled")
	}
	if _, err := read(s, "ana-other"); err == nil || !strings.Contains(err.Error(), "may not read") {
		t.Fatalf("another organization read the series: %v", err)
	}
	if _, err := read(s, ""); err == nil {
		t.Fatal("anonymous reading")
	}
	raw, err := r.op(s, OpBlueSeriesList, "ana-other", BlueSeriesListRequest{})
	if err != nil || !strings.Contains(string(raw), `"series":[]`) {
		t.Fatalf("listing of another organization: %s %v", raw, err)
	}
	raw, _ = r.op(s, OpBlueSeriesList, "ana-acme", BlueSeriesListRequest{})
	if !strings.Contains(string(raw), `"entity":"10.0.0.5"`) {
		t.Fatalf("%s", raw)
	}
	r.stop(s)

	s = r.start()
	defer r.stop(s)
	if res, err := read(s, "ana-acme"); err != nil || res.Points[0].Value != 1500 {
		t.Fatalf("not rebuilt after restart: %+v %v", res, err)
	}
}
