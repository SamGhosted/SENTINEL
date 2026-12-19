// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/SamGhosted/SENTINEL/ghost/internal/pqsig"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// releaseDomain separates release signatures from every other use of a key.
const releaseDomain = "ghost/release-sums/v1\x00"

// cmdRelease signs and verifies a release (docs/ghost/VERSIONS.md):
//
//	ghostd release provenance -dir DIR -version vX.Y.Z              -> ghost-provenance.json
//	ghostd release sign   -sums SHA256SUMS -key KEY -key-id ID     -> SHA256SUMS.sig
//	ghostd release verify -sums SHA256SUMS -trust TRUST.json [-dir DIR]
//
// The signature covers the checksum list, which lists the build provenance
// too; verify checks the signature with a trusted, unrevoked key (never one
// the release names for itself), refuses a revoked release or file, checks
// the SHA-256 of every file listed and that the provenance describes exactly
// those files. Keys: ghostd intel keygen (same format).
func cmdRelease(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 && args[0] == "provenance" {
		return releaseProvenance(args[1:], stdout, stderr)
	}
	if len(args) == 0 || (args[0] != "sign" && args[0] != "verify") {
		fmt.Fprintln(stderr, "usage: ghostd release provenance -dir DIR -version vX.Y.Z | sign -sums FILE -key KEY -key-id ID | verify -sums FILE -trust TRUST.json [-dir DIR]")
		return exitUsage
	}
	fs := newFlags("release "+args[0], stderr)
	sums := fs.String("sums", "SHA256SUMS", "checksum `file` (sha256sum format)")
	key := fs.String("key", "", "signing key `file` (sign)")
	keyID := fs.String("key-id", "", "key identifier (sign)")
	classical := fs.Bool("classical", false, "sign with Ed25519 alone (verifiers not yet migrated)")
	trust := fs.String("trust", "", "trusted keys `file` (verify)")
	dir := fs.String("dir", "", "directory of the files (verify; default: the checksum file's)")
	only := fs.String("only", "", "comma-separated `names`: check only these files (and the provenance), each must be listed (verify; an update downloads only what it installs)")
	if fs.Parse(args[1:]) != nil {
		return exitUsage
	}
	raw, err := os.ReadFile(*sums)
	if err != nil {
		return fail(stderr, err)
	}
	if args[0] == "sign" {
		if *key == "" || *keyID == "" {
			return exitUsage
		}
		priv, err := readKey(*key)
		if err != nil {
			return fail(stderr, err)
		}
		s, err := signFor(priv, labelRelease, "ghost.ghostd.v1", append([]byte(releaseDomain), raw...), *classical)
		if err != nil {
			return fail(stderr, err)
		}
		sig := map[string]string{"key_id": *keyID, "signature": base64.StdEncoding.EncodeToString(s)}
		b, _ := json.Marshal(sig)
		if err := os.WriteFile(*sums+".sig", append(b, '\n'), 0o644); err != nil { // #nosec G306 -- public signature
			return fail(stderr, err)
		}
		fmt.Fprintf(stdout, "signed %s with %s -> %s.sig\n", *sums, *keyID, *sums)
		return exitOK
	}
	t, err := readReleaseTrust(*trust)
	if err != nil {
		return fail(stderr, err)
	}
	if err := verifyRelease(raw, *sums+".sig", t, orDir(*dir, filepath.Dir(*sums)), stdout, splitOnly(*only)...); err != nil {
		return fail(stderr, err)
	}
	return exitOK
}

func splitOnly(s string) []string {
	var out []string
	for _, f := range strings.Split(s, ",") {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	return out
}

func orDir(d, def string) string {
	if d == "" {
		return def
	}
	return d
}

// verifyRelease checks the signature, then every listed file, or only the
// files named in only (plus the provenance) when it is not empty.
func verifyRelease(sums []byte, sigPath string, t releaseTrust, dir string, stdout io.Writer, only ...string) error {
	want := map[string]bool{}
	for _, o := range only {
		want[o] = true
	}
	sb, err := os.ReadFile(sigPath) // #nosec G304 -- file named by the operator on the command line or in the configuration
	if err != nil {
		return err
	}
	var sig struct {
		KeyID     string `json:"key_id"`
		Signature string `json:"signature"`
	}
	if err := json.Unmarshal(sb, &sig); err != nil {
		return errors.New("unreadable signature file")
	}
	if t.keyRevoked(sig.KeyID) {
		return fmt.Errorf("the release is signed by %s, a revoked key: do not install", sig.KeyID)
	}
	pub, ok := t.keys[sig.KeyID]
	s, err := base64.StdEncoding.DecodeString(sig.Signature)
	if !ok || err != nil || !pqsig.VerifyAny(pub, "ghost.ghostd.v1", append([]byte(releaseDomain), sums...), s) {
		return errors.New("the release signature does not verify against a trusted key: do not install")
	}
	listed := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(sums))
	n := 0
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		f := strings.Fields(line)
		if len(f) != 2 || len(f[0]) != 64 {
			return fmt.Errorf("malformed checksum line %q", line)
		}
		name := strings.TrimPrefix(f[1], "*")
		if name != filepath.Base(name) {
			return fmt.Errorf("checksum entry %q is not a plain file name", name)
		}
		if len(want) > 0 && !want[name] && name != provenanceFile {
			listed[name] = strings.ToLower(f[0])
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, name)) // #nosec G304 G703 -- file named by the operator on the command line or in the configuration
		if err != nil {
			return err
		}
		sum := sha256.Sum256(b)
		if hex.EncodeToString(sum[:]) != strings.ToLower(f[0]) {
			return fmt.Errorf("%s: checksum mismatch: do not install", name)
		}
		listed[name] = strings.ToLower(f[0])
		n++
	}
	if n == 0 {
		return errors.New("no file listed")
	}
	var missing []string
	for name := range want {
		if _, ok := listed[name]; !ok {
			missing = append(missing, name)
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		return fmt.Errorf("%s not listed in the signed checksums: do not install", strings.Join(missing, ", "))
	}
	if err := t.checkRevoked(sums, listed); err != nil {
		return err
	}
	if _, ok := listed[provenanceFile]; !ok {
		return errors.New("the release has no build provenance (" + provenanceFile + "): do not install")
	}
	praw, err := os.ReadFile(filepath.Join(dir, provenanceFile)) // #nosec G304 -- listed, signed and checked above
	if err != nil {
		return err
	}
	commit, err := checkProvenance(praw, listed)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "release verified: signature by %s, %d file(s) intact, built from commit %s, not revoked\n", sig.KeyID, n, commit)
	return nil
}
