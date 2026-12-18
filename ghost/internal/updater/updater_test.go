// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package updater

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/pkgvuln"
	"github.com/SamGhosted/SENTINEL/ghost/internal/threatintel"
)

var (
	ctx = context.Background()
	t0  = time.Date(2026, 11, 27, 6, 0, 0, 0, time.UTC)
)

type keys struct {
	priv    ed25519.PrivateKey
	trusted threatintel.Trusted
}

func newKeys(t *testing.T) keys {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return keys{priv: priv, trusted: threatintel.Trusted{"editor-1": pub}}
}

func kevJSON(cves ...string) []byte {
	var v []map[string]string
	for _, c := range cves {
		v = append(v, map[string]string{"cveID": c, "dateAdded": "2026-11-20"})
	}
	b, _ := json.Marshal(map[string]any{"catalogVersion": "2026.11.27", "dateReleased": "2026-11-27T00:00:00Z", "vulnerabilities": v})
	return b
}

func index(t *testing.T, eco string) []byte {
	var buf bytes.Buffer
	db := pkgvuln.Database{Ecosystem: eco, Records: 1, ByPackage: map[string][]pkgvuln.Advisory{
		"openssl": {{ID: "DSA-1", CVEs: []string{"CVE-2026-0001"}, Package: "openssl", Events: []pkgvuln.Event{{Introduced: "0"}, {Fixed: "3.0.2"}}}},
	}}
	if err := pkgvuln.WriteIndex(&buf, db, "abc", "2026-11-27"); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func (k keys) seal(t *testing.T, base, version string, payload []byte) []byte {
	t.Helper()
	e, err := Seal(base, version, "https://publisher.example/"+base, t0, "", payload, "editor-1", k.priv)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(e)
	return b
}

// stub is a Fetcher over a map, counting calls.
type stub struct {
	files map[string][]byte
	err   error
	calls int
}

func (s *stub) Name() string { return "stub" }
func (s *stub) Fetch(_ context.Context, base string) ([]byte, error) {
	s.calls++
	if s.err != nil {
		return nil, s.err
	}
	b, ok := s.files[base]
	if !ok {
		return nil, ErrNotPublished
	}
	return b, nil
}

type recorder struct {
	alerts  []Alert
	journal []string
	refuse  bool
}

func (r *recorder) Alert(_ context.Context, a Alert) error {
	r.alerts = append(r.alerts, a)
	return nil
}
func (r *recorder) j(_ context.Context, kind string, d map[string]string) error {
	if r.refuse {
		return errors.New("ledger down")
	}
	r.journal = append(r.journal, kind+":"+d["base"]+":"+d["version"])
	return nil
}

type reassessor struct {
	calls []string
	hits  []Exposure
}

func (r *reassessor) Reassess(_ context.Context, base string, watch map[string]bool) ([]Exposure, error) {
	r.calls = append(r.calls, base)
	var out []Exposure
	for _, h := range r.hits {
		if watch[h.CVE] {
			out = append(out, h)
		}
	}
	return out, nil
}

type rig struct {
	t   *testing.T
	k   keys
	u   *Updater
	rec *recorder
	re  *reassessor
	now time.Time
	dir string
}

func newRig(t *testing.T, bases ...string) *rig {
	r := &rig{t: t, k: newKeys(t), rec: &recorder{}, re: &reassessor{}, now: t0, dir: t.TempDir()}
	u, err := New(Config{StateDir: filepath.Join(r.dir, "bases"), InstallDir: filepath.Join(r.dir, "pkgdb"), Trusted: r.k.trusted,
		Bases: bases, Journal: r.rec.j, Alerter: r.rec, Reassessor: r.re, Now: func() time.Time { return r.now }})
	if err != nil {
		t.Fatal(err)
	}
	r.u = u
	return r
}

func (r *rig) installed(file string) []byte {
	b, _ := os.ReadFile(filepath.Join(r.dir, "pkgdb", file))
	return b
}

func (r *rig) state(base string) BaseState {
	for _, b := range r.u.State().Bases {
		if b.Base == base {
			return b
		}
	}
	r.t.Fatalf("no state for %s", base)
	return BaseState{}
}

func TestInstallVerifyAndRollback(t *testing.T) {
	r := newRig(t, "kev", "osv-Debian_12")
	f := &stub{files: map[string][]byte{
		"kev":           r.k.seal(t, "kev", "20261127T060000Z", kevJSON("CVE-2026-0001")),
		"osv-Debian_12": r.k.seal(t, "osv-Debian_12", "20261127T060000Z", index(t, "Debian:12")),
	}}
	res, err := r.u.Run(ctx, f, false)
	if err != nil || len(res) != 2 || res[0].Outcome != "installed" || res[1].Outcome != "installed" {
		t.Fatalf("%+v %v", res, err)
	}
	if !bytes.Equal(r.installed(pkgvuln.KEVFile), kevJSON("CVE-2026-0001")) || len(r.installed("osv-Debian_12.idx.gz")) == 0 {
		t.Fatal("bases not installed where the console reads them")
	}
	st := r.state("kev")
	if st.State != "ok" || st.Version != "20261127T060000Z" || !strings.Contains(st.Summary, "1 entrées") || !st.Next.Equal(t0.Add(KEVDue)) {
		t.Fatalf("%+v", st)
	}
	if r.state("osv-Debian_12").Next != t0.Add(Daily) || len(r.rec.journal) != 2 || len(r.re.calls) != 2 {
		t.Fatalf("%+v %v %v", r.state("osv-Debian_12"), r.rec.journal, r.re.calls)
	}
	// Not due yet: nothing fetched.
	f.calls = 0
	if res, _ := r.u.Run(ctx, f, false); f.calls != 0 || res[0].Outcome != "skipped" || r.u.Due() {
		t.Fatalf("%+v calls %d", res, f.calls)
	}
	// A newer KEV, then a rollback to the first.
	r.now = t0.Add(7 * time.Hour)
	f.files["kev"] = r.k.seal(t, "kev", "20261127T130000Z", kevJSON("CVE-2026-0001", "CVE-2026-0002"))
	if !r.u.Due() {
		t.Fatal("kev due after 6 h")
	}
	if res, _ := r.u.Run(ctx, f, false); res[0].Outcome != "installed" {
		t.Fatalf("%+v", res)
	}
	if st := r.state("kev"); st.Previous != "20261127T060000Z" {
		t.Fatalf("%+v", st)
	}
	res1, err := r.u.Rollback(ctx, "kev")
	if err != nil || res1.Version != "20261127T060000Z" || !bytes.Equal(r.installed(pkgvuln.KEVFile), kevJSON("CVE-2026-0001")) {
		t.Fatalf("%+v %v", res1, err)
	}
	if _, err := r.u.Rollback(ctx, "kev"); err == nil {
		t.Fatal("second rollback without a kept version")
	}
	if !strings.Contains(strings.Join(r.rec.journal, ","), "bases.rollback") {
		t.Fatalf("%v", r.rec.journal)
	}
}

func TestRefusedBasesKeepTheOldOne(t *testing.T) {
	r := newRig(t, "kev")
	good := r.k.seal(t, "kev", "20261127T060000Z", kevJSON("CVE-2026-0001"))
	f := &stub{files: map[string][]byte{"kev": good}}
	if _, err := r.u.Run(ctx, f, false); err != nil {
		t.Fatal(err)
	}
	other := newKeys(t)
	tampered := bytes.Replace(r.k.seal(t, "kev", "20261128T060000Z", kevJSON("CVE-2026-0001")), []byte("publisher.example"), []byte("elsewhere.example"), 1)
	cases := map[string][]byte{
		"unsigned key":    other.seal(t, "kev", "20261128T060000Z", kevJSON("CVE-2026-0003")),
		"tampered":        tampered,
		"corrupt content": r.k.seal(t, "kev", "20261128T060000Z", []byte(`{"catalogVersion":"x"}`)),
		"older":           r.k.seal(t, "kev", "20261126T060000Z", kevJSON("CVE-2026-0004")),
		"other base":      r.k.seal(t, "epss", "20261128T060000Z", []byte("x")),
		"not json":        []byte("<html>"),
	}
	for name, raw := range cases {
		f.files["kev"] = raw
		r.rec.alerts = nil
		res, err := r.u.Run(ctx, f, true)
		if err != nil || res[0].Outcome != "failed" {
			t.Fatalf("%s: %+v %v", name, res, err)
		}
		if !bytes.Equal(r.installed(pkgvuln.KEVFile), kevJSON("CVE-2026-0001")) {
			t.Fatalf("%s: the base in service was replaced", name)
		}
		st := r.state("kev")
		if st.State != "failed" || st.Version != "20261127T060000Z" || st.LastError == "" {
			t.Fatalf("%s: %+v", name, st)
		}
		if len(r.rec.alerts) == 0 || r.rec.alerts[0].Kind != "update-failed" {
			t.Fatalf("%s: no alert: %+v", name, r.rec.alerts)
		}
	}
	// A network failure is a failure too; the same version again is
	// "current".
	f.err = errors.New("unreachable")
	if res, _ := r.u.Run(ctx, f, true); res[0].Outcome != "failed" {
		t.Fatalf("%+v", res)
	}
	f.err, f.files["kev"] = nil, good
	if res, _ := r.u.Run(ctx, f, true); res[0].Outcome != "current" || r.state("kev").State != "ok" {
		t.Fatalf("%+v", res)
	}
	// Without the ledger, nothing is installed.
	r.rec.refuse = true
	f.files["kev"] = r.k.seal(t, "kev", "20261129T060000Z", kevJSON("CVE-2026-0005"))
	if res, _ := r.u.Run(ctx, f, true); res[0].Outcome != "failed" || !bytes.Equal(r.installed(pkgvuln.KEVFile), kevJSON("CVE-2026-0001")) {
		t.Fatalf("%+v", res)
	}
}

// A new KEV entry present on an inventory raises a high alert at once.
func TestNewKEVOnInventoryAlerts(t *testing.T) {
	r := newRig(t, "kev")
	r.re.hits = []Exposure{{Host: "lnx", CVE: "CVE-2026-0002"}, {Host: "web", CVE: "CVE-2026-0001"}}
	f := &stub{files: map[string][]byte{"kev": r.k.seal(t, "kev", "20261127T060000Z", kevJSON("CVE-2026-0001"))}}
	if _, err := r.u.Run(ctx, f, false); err != nil {
		t.Fatal(err)
	}
	if len(r.rec.alerts) != 0 {
		t.Fatalf("first install has no previous catalogue to compare: %+v", r.rec.alerts)
	}
	f.files["kev"] = r.k.seal(t, "kev", "20261127T120000Z", kevJSON("CVE-2026-0001", "CVE-2026-0002"))
	if _, err := r.u.Run(ctx, f, true); err != nil {
		t.Fatal(err)
	}
	if len(r.rec.alerts) != 1 {
		t.Fatalf("%+v", r.rec.alerts)
	}
	a := r.rec.alerts[0]
	if a.Severity != "high" || a.Kind != "kev-new" || fmt.Sprint(a.Hosts) != "[lnx]" || fmt.Sprint(a.CVEs) != "[CVE-2026-0002]" {
		t.Fatalf("%+v", a)
	}
	if st := r.state("kev"); fmt.Sprint(st.NewKEV) != "[CVE-2026-0002]" {
		t.Fatalf("new entries not recorded for the console: %+v", st)
	}
}

func TestStaleAndRequest(t *testing.T) {
	r := newRig(t, "kev")
	f := &stub{files: map[string][]byte{"kev": r.k.seal(t, "kev", "20261127T060000Z", kevJSON("CVE-2026-0001"))}}
	if _, err := r.u.Run(ctx, f, false); err != nil {
		t.Fatal(err)
	}
	r.now = t0.Add(8 * 24 * time.Hour)
	f.err = errors.New("unreachable")
	r.rec.alerts = nil
	_, _ = r.u.Run(ctx, f, false)
	_, _ = r.u.Run(ctx, f, true)
	stale := 0
	for _, a := range r.rec.alerts {
		if a.Kind == "base-stale" {
			stale++
		}
	}
	if stale != 1 {
		t.Fatalf("stale alerts: %d (once a day)", stale)
	}
	// The console's button leaves a request; the next round runs at once.
	r.now = t0.Add(8*24*time.Hour + time.Minute)
	f.err = nil
	if err := Request(filepath.Join(r.dir, "bases"), r.now); err != nil {
		t.Fatal(err)
	}
	st, _ := ReadState(filepath.Join(r.dir, "bases"))
	if st.Requested.IsZero() || !r.u.Due() {
		t.Fatal("request not recorded")
	}
	f.calls = 0
	if _, err := r.u.Run(ctx, f, false); err != nil || f.calls != 1 {
		t.Fatalf("calls %d %v", f.calls, err)
	}
	if st, _ := ReadState(filepath.Join(r.dir, "bases")); !st.Requested.IsZero() {
		t.Fatal("request not cleared")
	}
}

func TestImportFromRemovableMedia(t *testing.T) {
	r := newRig(t, "kev", "epss")
	media := t.TempDir()
	_ = os.WriteFile(filepath.Join(media, "kev.json"), r.k.seal(t, "kev", "20261127T060000Z", kevJSON("CVE-2026-0001")), 0o600)
	res, err := r.u.Import(ctx, media)
	if err != nil || len(res) != 1 || res[0].Base != "kev" || res[0].Outcome != "installed" {
		t.Fatalf("%+v %v", res, err)
	}
	if st := r.state("kev"); !strings.HasPrefix(st.Channel, "support:") {
		t.Fatalf("%+v", st)
	}
	if st := r.state("epss"); st.State != "missing" {
		t.Fatalf("%+v", st)
	}
}

func TestIndexMustMatchItsBase(t *testing.T) {
	r := newRig(t, "osv-Debian_12")
	f := &stub{files: map[string][]byte{"osv-Debian_12": r.k.seal(t, "osv-Debian_12", "20261127T060000Z", index(t, "Ubuntu:22.04"))}}
	if res, _ := r.u.Run(ctx, f, false); res[0].Outcome != "failed" || !strings.Contains(res[0].Error, "Ubuntu") {
		t.Fatalf("%+v", res)
	}
}

func TestConfigAndFetchers(t *testing.T) {
	k := newKeys(t)
	dir := t.TempDir()
	j := func(context.Context, string, map[string]string) error { return nil }
	for name, cfg := range map[string]Config{
		"no keys":  {StateDir: dir, InstallDir: dir, Journal: j, Bases: []string{"kev"}},
		"no bases": {StateDir: dir, InstallDir: dir, Journal: j, Trusted: k.trusted},
		"unknown":  {StateDir: dir, InstallDir: dir, Journal: j, Trusted: k.trusted, Bases: []string{"yara"}},
		"bad name": {StateDir: dir, InstallDir: dir, Journal: j, Trusted: k.trusted, Bases: []string{"../kev"}},
		"period":   {StateDir: dir, InstallDir: dir, Journal: j, Trusted: k.trusted, Bases: []string{"kev"}, Every: map[string]time.Duration{"kev": time.Minute}},
	} {
		if _, err := New(cfg); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	for _, bad := range []string{"http://mirror.example", "https://u:p@mirror.example", "https://mirror.example/?x=1", "ftp://x"} {
		if _, err := NewHTTPFetcher(bad); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
	// The HTTPS fetcher: found, not published, no redirect followed.
	body := k.seal(t, "kev", "20261127T060000Z", kevJSON("CVE-2026-0001"))
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/bases/kev.json":
			_, _ = w.Write(body)
		case "/bases/epss.json":
			http.Redirect(w, r, "https://elsewhere.example/x", http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	h, err := NewHTTPFetcher(srv.URL + "/bases/")
	if err != nil {
		t.Fatal(err)
	}
	h.Client.Transport = srv.Client().Transport
	if got, err := h.Fetch(ctx, "kev"); err != nil || !bytes.Equal(got, body) {
		t.Fatalf("%v", err)
	}
	if _, err := h.Fetch(ctx, "intel"); !errors.Is(err, ErrNotPublished) {
		t.Fatal(err)
	}
	if _, err := h.Fetch(ctx, "epss"); err == nil {
		t.Fatal("redirect followed")
	}
	if _, err := (DirFetcher{Dir: dir}).Fetch(ctx, "../etc"); err == nil {
		t.Fatal("path outside the directory")
	}
}

// Whatever an envelope holds, Open neither panics nor accepts it unsigned.
func FuzzOpen(f *testing.F) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	e, _ := Seal("kev", "20261127T060000Z", "x", t0, "", []byte("{}"), "k", priv)
	b, _ := json.Marshal(e)
	f.Add(b)
	f.Add([]byte(`{"format":"ghost.base.v1"}`))
	trusted := threatintel.Trusted{"k": pub}
	f.Fuzz(func(t *testing.T, raw []byte) {
		if env, err := Open(raw, trusted); err == nil && env.Signature == nil {
			t.Fatal("unsigned envelope accepted")
		}
	})
}
