// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCLI(t *testing.T) {
	dir := t.TempDir()
	ok := `{"nodes":[{"id":"d","kind":"deployment","attrs":{"digest":"sha256:a"}},{"id":"a","kind":"artifact","attrs":{"digest":"sha256:a","approved":"true"}},{"id":"o","kind":"owner"}],
"edges":[{"from":"d","rel":"runs","to":"a"},{"from":"d","rel":"owned_by","to":"o"},{"from":"a","rel":"owned_by","to":"o"}]}`
	bad := strings.Replace(ok, `"digest":"sha256:a"}},{"id":"a"`, `"digest":"sha256:b"}},{"id":"a"`, 1)
	p := func(name, s string) string {
		f := filepath.Join(dir, name)
		os.WriteFile(f, []byte(s), 0o600)
		return f
	}
	prev, cur := p("prev.json", ok), p("cur.json", bad)
	var out bytes.Buffer
	if c := run([]string{"-previous", prev, cur}, time.Now(), &out, &out); c != 1 || !strings.Contains(out.String(), "NOUVELLE [high] d : digest_mismatch") {
		t.Fatalf("%d %s", c, out.String())
	}
	out.Reset()
	if c := run([]string{"-previous", cur, cur}, time.Now(), &out, &out); c != 0 {
		t.Fatalf("no change should exit 0: %s", out.String())
	}
	if c := run([]string{p("junk.json", "{")}, time.Now(), &out, &out); c != 2 {
		t.Fatal("junk accepted")
	}
}
