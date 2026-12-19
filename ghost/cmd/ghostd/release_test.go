// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// releaseFixture builds a signed release in a temporary directory: one
// binary, its provenance (from the CI environment), SHA256SUMS and its
// signature by key "rel-1". It returns the directory, the checksum file
// and the trust file.
func releaseFixture(t *testing.T) (dir, sums, trust string) {
	t.Helper()
	dir = t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "ghostd-linux-amd64"), []byte("binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GITHUB_SHA", "0123456789abcdef0123456789abcdef01234567")
	t.Setenv("GITHUB_REPOSITORY", "SamGhosted/SENTINEL")
	t.Setenv("GITHUB_REF", "refs/tags/ghost-v0.1.0")
	if code := cmdRelease([]string{"provenance", "-dir", dir, "-version", "v0.1.0"}, io.Discard, io.Discard); code != exitOK {
		t.Fatal("provenance")
	}
	writeSums(t, dir)
	sums = filepath.Join(dir, "SHA256SUMS")
	key := filepath.Join(t.TempDir(), "k")
	trust = filepath.Join(t.TempDir(), "trust.json")
	if code := intelKeygen([]string{"-out", key, "-pub", trust, "-key-id", "rel-1", "-use", "release"}, io.Discard, io.Discard); code != exitOK {
		t.Fatal("keygen")
	}
	if code := cmdRelease([]string{"sign", "-sums", sums, "-key", key, "-key-id", "rel-1"}, io.Discard, io.Discard); code != exitOK {
		t.Fatal("sign")
	}
	return dir, sums, trust
}

// writeSums lists every file of dir (but the list and its signature), as sha256sum does.
func writeSums(t *testing.T, dir string) {
	t.Helper()
	entries, _ := os.ReadDir(dir)
	var b strings.Builder
	for _, e := range entries {
		if e.Name() == "SHA256SUMS" || e.Name() == "SHA256SUMS.sig" {
			continue
		}
		raw, _ := os.ReadFile(filepath.Join(dir, e.Name()))
		s := sha256.Sum256(raw)
		b.WriteString(hex.EncodeToString(s[:]) + "  " + e.Name() + "\n")
	}
	if err := os.WriteFile(filepath.Join(dir, "SHA256SUMS"), []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
}

func verifyOut(sums, trust string) (int, string, string) {
	var out, errb bytes.Buffer
	code := cmdRelease([]string{"verify", "-sums", sums, "-trust", trust}, &out, &errb)
	return code, out.String(), errb.String()
}

func TestReleaseSignVerify(t *testing.T) {
	dir, sums, trust := releaseFixture(t)
	if code, out, errs := verifyOut(sums, trust); code != exitOK || !strings.Contains(out, "2 file(s) intact") || !strings.Contains(out, "commit 0123456789abcdef") {
		t.Fatalf("verify: %s %s", out, errs)
	}
	bin := filepath.Join(dir, "ghostd-linux-amd64")
	_ = os.WriteFile(bin, []byte("binary, tampered"), 0o755)
	if code, _, errs := verifyOut(sums, trust); code == exitOK || !strings.Contains(errs, "mismatch") {
		t.Fatalf("tampered binary accepted: %s", errs)
	}
	_ = os.WriteFile(bin, []byte("binary"), 0o755)
	raw, _ := os.ReadFile(sums)
	_ = os.WriteFile(sums, []byte(strings.Replace(string(raw), string(raw[:64]), strings.Repeat("0", 64), 1)), 0o644)
	if code, _, errs := verifyOut(sums, trust); code == exitOK || !strings.Contains(errs, "signature does not verify") {
		t.Fatalf("altered checksum list accepted: %s", errs)
	}
}

// addRevocation adds a revocation section to the trust file.
func addRevocation(t *testing.T, trust string, revoked map[string]any) {
	t.Helper()
	raw, _ := os.ReadFile(trust)
	var f map[string]any
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	f["revoked"] = revoked
	b, _ := json.Marshal(f)
	if err := os.WriteFile(trust, b, 0o644); err != nil {
		t.Fatal(err)
	}
}

// TestReleaseRevocation: a revoked release, file or key is refused, with
// the reason, even though its signature is valid.
func TestReleaseRevocation(t *testing.T) {
	cases := []struct {
		name    string
		revoked func(sums string) map[string]any
		want    string
	}{
		{"release", func(sums string) map[string]any {
			raw, _ := os.ReadFile(sums)
			d := sha256.Sum256(raw)
			return map[string]any{"releases": []map[string]string{{"sums_sha256": hex.EncodeToString(d[:]), "version": "v0.1.0", "reason": "build machine compromised"}}}
		}, "release v0.1.0 is revoked: build machine compromised"},
		{"file", func(string) map[string]any {
			d := sha256.Sum256([]byte("binary"))
			return map[string]any{"files": []map[string]string{{"sha256": hex.EncodeToString(d[:]), "reason": "regression in the decision point"}}}
		}, "ghostd-linux-amd64 is revoked: regression in the decision point"},
		{"key", func(string) map[string]any {
			return map[string]any{"keys": []string{"rel-1"}}
		}, "revoked key"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, sums, trust := releaseFixture(t)
			addRevocation(t, trust, c.revoked(sums))
			if code, out, errs := verifyOut(sums, trust); code == exitOK || !strings.Contains(errs, c.want) {
				t.Fatalf("revoked %s accepted: %s %s", c.name, out, errs)
			}
		})
	}
	// A revocation without a reason is refused: the operator must know why.
	_, sums, trust := releaseFixture(t)
	addRevocation(t, trust, map[string]any{"files": []map[string]string{{"sha256": strings.Repeat("a", 64)}}})
	if code, _, errs := verifyOut(sums, trust); code == exitOK || !strings.Contains(errs, "reason") {
		t.Fatalf("revocation without reason: %s", errs)
	}
}

// TestReleaseProvenance: the provenance is required, signed through the
// checksum list, and must describe exactly the released files.
func TestReleaseProvenance(t *testing.T) {
	// No provenance.
	dir, sums, trust := releaseFixture(t)
	_ = os.Remove(filepath.Join(dir, provenanceFile))
	writeSums(t, dir)
	key := filepath.Join(t.TempDir(), "k")
	trust2 := filepath.Join(t.TempDir(), "trust.json")
	_ = intelKeygen([]string{"-out", key, "-pub", trust2, "-key-id", "rel-1", "-use", "release"}, io.Discard, io.Discard)
	_ = cmdRelease([]string{"sign", "-sums", sums, "-key", key, "-key-id", "rel-1"}, io.Discard, io.Discard)
	if code, _, errs := verifyOut(sums, trust2); code == exitOK || !strings.Contains(errs, "no build provenance") {
		t.Fatalf("release without provenance accepted: %s", errs)
	}

	// A file released but not described (added after the provenance).
	dir, sums, _ = releaseFixture(t)
	_ = os.WriteFile(filepath.Join(dir, "extra-tool"), []byte("x"), 0o755)
	writeSums(t, dir)
	_ = intelKeygen([]string{"-out", key, "-pub", trust2, "-key-id", "rel-1", "-use", "release"}, io.Discard, io.Discard)
	_ = cmdRelease([]string{"sign", "-sums", sums, "-key", key, "-key-id", "rel-1"}, io.Discard, io.Discard)
	if code, _, errs := verifyOut(sums, trust2); code == exitOK || !strings.Contains(errs, "extra-tool is released but not described") {
		t.Fatalf("undescribed file accepted: %s", errs)
	}
	_ = trust

	// No commit in the environment: no provenance is written.
	t.Setenv("GITHUB_SHA", "")
	var errb bytes.Buffer
	if code := cmdRelease([]string{"provenance", "-dir", t.TempDir(), "-version", "v0.1.0"}, io.Discard, &errb); code == exitOK || !strings.Contains(errb.String(), "GITHUB_SHA") {
		t.Fatalf("provenance without commit: %s", errb.String())
	}
}

// TestReleaseVerifyOnly: an update checks only the files it downloaded, but
// those must be listed in the signed checksums and intact.
func TestReleaseVerifyOnly(t *testing.T) {
	dir, sums, trust := releaseFixture(t)
	run := func(only string) (int, string) {
		var out, errb bytes.Buffer
		code := cmdRelease([]string{"verify", "-sums", sums, "-trust", trust, "-only", only}, &out, &errb)
		return code, errb.String()
	}
	if code, errs := run("ghostd-linux-amd64"); code != exitOK {
		t.Fatalf("listed file refused: %s", errs)
	}
	if code, errs := run("ghost_9.9.9_amd64.deb"); code == exitOK || !strings.Contains(errs, "not listed") {
		t.Fatalf("unlisted file accepted: %s", errs)
	}
	_ = os.WriteFile(filepath.Join(dir, "ghostd-linux-amd64"), []byte("tampered"), 0o755)
	if code, errs := run("ghostd-linux-amd64"); code == exitOK || !strings.Contains(errs, "mismatch") {
		t.Fatalf("tampered file accepted: %s", errs)
	}
	_ = os.Remove(filepath.Join(dir, "ghostd-linux-amd64"))
	if code, errs := run(provenanceFile); code != exitOK {
		t.Fatalf("absent, unrequested file blocked the check: %s", errs)
	}
}
