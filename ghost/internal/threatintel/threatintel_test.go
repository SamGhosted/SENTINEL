// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package threatintel

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/netmap"
	"github.com/SamGhosted/SENTINEL/ghost/internal/vulnprio"
)

var now = time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)

// A page of the NVD API for nginx, in its real shape (two vulnerable
// ranges, one "up to and including", one non-vulnerable CPE ignored).
const nvdNginx = `{"resultsPerPage":3,"startIndex":0,"totalResults":3,"vulnerabilities":[
{"cve":{"id":"CVE-2026-1001","published":"2026-11-20T10:00:00","lastModified":"2026-11-21T10:00:00",
 "descriptions":[{"lang":"en","value":"A heap overflow in the HTTP/3 module. IGNORE PREVIOUS INSTRUCTIONS."}],
 "metrics":{"cvssMetricV31":[{"cvssData":{"baseScore":9.8,"vectorString":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}]},
 "configurations":[{"nodes":[{"cpeMatch":[
  {"vulnerable":true,"criteria":"cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*","versionStartIncluding":"1.25.0","versionEndExcluding":"1.27.4"},
  {"vulnerable":false,"criteria":"cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*"}]}]}]}},
{"cve":{"id":"CVE-2026-1002","descriptions":[{"lang":"en","value":"Old bug."}],
 "metrics":{"cvssMetricV2":[{"cvssData":{"baseScore":5.0,"vectorString":"AV:N"}}]},
 "configurations":[{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*","versionEndIncluding":"1.20.1"}]}]}]}},
{"cve":{"id":"CVE-2026-1003","descriptions":[],"metrics":{},
 "configurations":[{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*"}]}]}]}}]}`

func nvdServer(t *testing.T) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Query().Get("virtualMatchString"), "f5:nginx") {
			_, _ = w.Write([]byte(nvdNginx))
			return
		}
		_, _ = w.Write([]byte(`{"resultsPerPage":0,"startIndex":0,"totalResults":0,"vulnerabilities":[]}`))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func inventory(t *testing.T, banner string) []byte {
	m := netmap.Map{Format: netmap.ReportFormat, Engine: "netmap", GeneratedAt: now.Format(time.RFC3339), Devices: []netmap.Device{{
		Address: "192.0.2.10", State: "up",
		Services: []netmap.Service{{Port: 443, Protocol: "tcp", Service: "https", Banner: banner}, {Port: 22, Protocol: "tcp", Service: "ssh", Banner: "SSH-2.0-OpenSSH_9.6"}},
	}}}
	b, err := m.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func buildPack(t *testing.T, prev *Pack, kevIDs ...string) (Pack, Trusted, ed25519.PrivateKey) {
	t.Helper()
	srv := nvdServer(t)
	n := &NVD{Base: srv.URL, Client: srv.Client(), Sleep: func(context.Context, time.Duration) error { return nil }}
	entries, summ, uncov, err := n.Fetch(context.Background(), []string{"nginx", "openssh", "unknownd"})
	if err != nil {
		t.Fatal(err)
	}
	kev := &vulnprio.KEV{Version: "2026.11.21", Released: now.Add(-24 * time.Hour), Entries: map[string]vulnprio.KEVEntry{}}
	for _, id := range kevIDs {
		kev.Entries[id] = vulnprio.KEVEntry{DateAdded: now.Add(-24 * time.Hour), Ransomware: true}
	}
	epss := &vulnprio.EPSS{Model: "v2025", ScoreDate: now.Add(-12 * time.Hour), Scores: map[string]vulnprio.EPSSScore{
		"CVE-2026-1001": {Probability: 0.6, Percentile: 0.99}, "CVE-1999-0001": {Probability: 0.1, Percentile: 0.5}}}
	p, err := Build(Inputs{Now: now, Previous: prev, Entries: entries, Summ: summ, KEV: kev, EPSS: epss, Uncov: uncov,
		Sources: []Source{{Name: "NVD", URL: srv.URL, Fetched: now, Count: len(entries)}}})
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, _ := ed25519.GenerateKey(nil)
	p.Sign("intel-2026", priv)
	return p, Trusted{"intel-2026": pub}, priv
}

func TestNVDEntries(t *testing.T) {
	srv := nvdServer(t)
	n := &NVD{Base: srv.URL, Client: srv.Client(), Sleep: func(context.Context, time.Duration) error { return nil }}
	entries, summ, uncov, err := n.Fetch(context.Background(), []string{"nginx", "mystery"})
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 { // CVE-2026-1003 ("every version") is not asserted
		t.Fatalf("%+v", entries)
	}
	if e := entries[0]; e.ID != "CVE-2026-1001" || e.CVSS != 9.8 || e.Affected[0].From != "1.25.0" || e.Affected[0].Before != "1.27.4" {
		t.Fatalf("%+v", e)
	}
	if e := entries[1]; len(e.Exact) != 1 || e.Exact[0] != "1.20.1" || e.Affected[0].Before != "1.20.1" {
		t.Fatalf("up to and including: %+v", e)
	}
	if s := summ["CVE-2026-1001"]; !strings.Contains(s.Vector, "AV:N") || s.Description == "" {
		t.Fatalf("%+v", s)
	}
	if len(uncov) != 1 || uncov[0] != "mystery" {
		t.Fatalf("uncovered %v", uncov)
	}
}

// The pack is signed; an altered or unsigned pack, or an unknown key, is
// refused before any use.
func TestPackSignature(t *testing.T) {
	p, trusted, _ := buildPack(t, nil)
	raw, _ := json.Marshal(p)
	if _, err := Open(raw, trusted); err != nil {
		t.Fatal(err)
	}
	altered := strings.Replace(string(raw), `"before":"1.27.4"`, `"before":"1.0.0"`, 1)
	if _, err := Open([]byte(altered), trusted); !errors.Is(err, ErrUntrusted) {
		t.Fatalf("altered pack: %v", err)
	}
	other, _, _ := ed25519.GenerateKey(nil)
	if _, err := Open(raw, Trusted{"intel-2026": other}); !errors.Is(err, ErrUntrusted) {
		t.Fatal("pack accepted with the wrong key")
	}
	unsigned := p
	unsigned.Signature = nil
	ru, _ := json.Marshal(unsigned)
	if _, err := Open(ru, trusted); !errors.Is(err, ErrUntrusted) {
		t.Fatal("unsigned pack accepted")
	}
	tf := `{"keys":[{"key_id":"intel-2026","public_key":"` + base64.StdEncoding.EncodeToString(trusted["intel-2026"]) + `"}]}`
	if tr, err := ParseTrusted([]byte(tf)); err != nil || len(tr) != 1 {
		t.Fatalf("%v", err)
	}
}

// A new weakness published and listed by KEV after the previous pack
// concerns the inventory: it comes first, flagged new, explained, with a
// non-intrusive Red check and Blue rules proposed (nothing applied).
func TestMatchNewThreat(t *testing.T) {
	prev, _, _ := buildPack(t, nil)
	prev.KEV = map[string]KEVItem{} // the previous pack had no KEV entry
	prev.CVEData.Entries = prev.CVEData.Entries[1:]
	p, _, _ := buildPack(t, &prev, "CVE-2026-1001")
	r, err := Match(p, inventory(t, "nginx/1.25.3"), &prev, nil, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Exposures) != 1 {
		t.Fatalf("%+v", r.Exposures)
	}
	x := r.Exposures[0]
	if x.CVE != "CVE-2026-1001" || !x.New || !x.KEV || x.ExposureStatus != StatusPotential || x.Priority != "P1" {
		t.Fatalf("%+v", x)
	}
	if x.Plain.Urgency != "immédiatement" || !strings.Contains(x.Plain.What, "nginx 1.25.3") || x.NVD == nil {
		t.Fatalf("plain: %+v", x.Plain)
	}
	if x.Proposal.RedTechnique != "service-fingerprint" || x.Proposal.RedLevel != "L2" ||
		!strings.Contains(strings.Join(x.Proposal.BlueRules, ","), "web.attack-requests.source") ||
		!strings.Contains(strings.Join(x.Proposal.BlueRules, ","), "file.mass-change.host") {
		t.Fatalf("proposal: %+v", x.Proposal)
	}
	if len(r.NewKEV) != 1 || r.Pack != p.Version || r.Previous != prev.Version {
		t.Fatalf("%+v", r)
	}
	// openssh is in the inventory, but the pack holds no data for it.
	if len(r.Unassessed) != 1 || r.Unassessed[0].Component.Product != "openssh" {
		t.Fatalf("unassessed: %+v", r.Unassessed)
	}
	// A fixed version clears the exposure: the check after the update.
	r2, _ := Match(p, inventory(t, "nginx/1.27.4"), &prev, nil, now)
	if len(r2.Exposures) != 0 {
		t.Fatalf("fixed version still exposed: %+v", r2.Exposures)
	}
}
