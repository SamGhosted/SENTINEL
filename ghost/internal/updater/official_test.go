// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package updater

import (
	"archive/zip"
	"bytes"
	"crypto/ed25519"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/pkgvuln"
)

func osvZip(t *testing.T) []byte {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, _ := zw.Create("DSA-9.json")
	_, _ = w.Write([]byte(`{"id":"DSA-9","aliases":["CVE-2026-0009"],"affected":[{"package":{"ecosystem":"Debian:12","name":"openssl"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"3.0.9"}]}]}]}`))
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestOfficialSources(t *testing.T) {
	zipped := osvZip(t)
	hits := map[string]int{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits[r.URL.Path]++
		switch r.URL.Path {
		case "/kev.json":
			_, _ = w.Write(kevJSON("CVE-2026-0001"))
		case "/osv/Debian%3A12/all.zip", "/osv/Debian:12/all.zip":
			_, _ = w.Write(zipped)
		case "/bad.json":
			_, _ = w.Write([]byte("not json"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	_, key, _ := ed25519.GenerateKey(nil)
	dir := t.TempDir()
	rec := &recorder{}
	now := t0
	u, err := New(Config{StateDir: filepath.Join(dir, "bases"), InstallDir: filepath.Join(dir, "pkgdb"), Trusted: LocalTrust(key),
		Bases: []string{"kev", "osv-Debian_12"}, Journal: rec.j, Alerter: rec, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	// The distribution index must exist (downloaded once from the console).
	if err := os.MkdirAll(filepath.Join(dir, "pkgdb"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "pkgdb", "osv-Debian_12.idx.gz"), index(t, "Debian:12"), 0o600); err != nil {
		t.Fatal(err)
	}
	f := NewOfficialFetcher(filepath.Join(dir, "pkgdb"), key)
	f.KEV, f.OSV, f.Now = srv.URL+"/kev.json", srv.URL+"/osv", func() time.Time { return now }
	res, err := u.Run(ctx, f, true)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range res {
		if r.Outcome != "installed" {
			t.Fatalf("%+v", res)
		}
	}
	db, _, err := pkgvuln.ReadIndex(bytes.NewReader(mustRead(t, filepath.Join(dir, "pkgdb", "osv-Debian_12.idx.gz"))), "Debian:12", map[string]bool{"openssl": true})
	if err != nil || len(db.ByPackage["openssl"]) != 1 || db.ByPackage["openssl"][0].ID != "DSA-9" {
		t.Fatalf("index not rebuilt from OSV: %v %+v", err, db)
	}

	// An invalid download is refused, the installed base is kept.
	now = now.Add(time.Hour)
	f.KEV = srv.URL + "/bad.json"
	res, _ = u.Run(ctx, f, true)
	if res[0].Outcome != "failed" || !bytes.Equal(mustRead(t, filepath.Join(dir, "pkgdb", pkgvuln.KEVFile)), kevJSON("CVE-2026-0001")) {
		t.Fatalf("bad KEV accepted: %+v", res)
	}

	// Plain http elsewhere than the test loopback is refused.
	f.KEV = "http://example.com/kev.json"
	if _, err := f.Fetch(ctx, "kev"); err == nil {
		t.Fatal("http source accepted")
	}
	// intel only comes from a publisher.
	if _, err := f.Fetch(ctx, "intel"); err != ErrNotPublished {
		t.Fatal(err)
	}
}

func mustRead(t *testing.T, p string) []byte {
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestOfficialDNSBlockList: the home mode's list of dangerous domains is
// fetched, validated (enough domains) and installed for the DNS filter.
func TestOfficialDNSBlockList(t *testing.T) {
	var body string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(body)) }))
	defer srv.Close()
	_, key, _ := ed25519.GenerateKey(nil)
	dir := t.TempDir()
	rec := &recorder{}
	u, err := New(Config{StateDir: filepath.Join(dir, "bases"), InstallDir: filepath.Join(dir, "pkgdb"), Trusted: LocalTrust(key),
		Bases: []string{"dns-malware"}, Journal: rec.j, Alerter: rec, Now: func() time.Time { return t0 }})
	if err != nil {
		t.Fatal(err)
	}
	f := NewOfficialFetcher(filepath.Join(dir, "pkgdb"), key)
	f.DNSBlock, f.Now = map[string]string{"dns-malware": srv.URL + "/l"}, func() time.Time { return t0 }
	body = "0.0.0.0 only.example\n"
	if res, _ := u.Run(ctx, f, true); res[0].Outcome != "failed" {
		t.Fatalf("a near-empty list was installed: %+v", res)
	}
	var b strings.Builder
	for i := 0; i < 50; i++ {
		fmt.Fprintf(&b, "0.0.0.0 bad%d.example\n", i)
	}
	body = b.String()
	if res, _ := u.Run(ctx, f, true); res[0].Outcome != "installed" {
		t.Fatalf("%+v", res)
	}
	if !strings.Contains(string(mustRead(t, filepath.Join(dir, "pkgdb", "dns-malware.hosts"))), "bad49.example") {
		t.Fatal("list not installed")
	}
}
