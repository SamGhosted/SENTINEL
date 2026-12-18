// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package main

import (
	"archive/zip"
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestIndexThenAssess(t *testing.T) {
	dir := t.TempDir()
	zp := filepath.Join(dir, "all.zip")
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	f, _ := w.Create("DEBIAN-CVE-2024-1111.json")
	f.Write([]byte(`{"id":"DEBIAN-CVE-2024-1111","upstream":["CVE-2024-1111"],"affected":[{"package":{"name":"openssl","ecosystem":"Debian:12"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"3.0.11-1~deb12u3"}]}]}]}`))
	w.Close()
	os.WriteFile(zp, b.Bytes(), 0o600)
	exp := filepath.Join(dir, "srv.json")
	os.WriteFile(exp, []byte(`{"format":"ghost.confcollect.v1","platform":"linux","host":"srv1","collected_at":"2026-11-23T10:00:00Z","data":{"packages":{"ecosystem":"Debian:12","manager":"dpkg","items":[{"name":"libssl3","version":"3.0.11-1~deb12u2","source":"openssl"}]}}}`), 0o600)
	var o, e bytes.Buffer
	db := filepath.Join(dir, "db")
	if c := run(context.Background(), []string{"index", "-ecosystem", "Debian:12", "-zip", zp, "-out", db}, &o, &e); c != 0 {
		t.Fatal(e.String())
	}
	if c := run(context.Background(), []string{"assess", "-in", exp, "-db", db}, &o, &e); c != 0 || !strings.Contains(o.String(), "openssl 3.0.11-1~deb12u2 → 3.0.11-1~deb12u3") {
		t.Fatal(o.String(), e.String())
	}
	o.Reset()
	if c := run(context.Background(), []string{"assess", "-in", exp, "-db", db, "-format", "findings"}, &o, &e); c != 0 || !strings.Contains(o.String(), "CVE-2024-1111") {
		t.Fatal(o.String(), e.String())
	}
	if c := run(context.Background(), []string{"index", "-ecosystem", "Debian:11", "-zip", zp, "-out", db}, &o, &e); c == 0 {
		t.Fatal("empty release accepted")
	}
}
