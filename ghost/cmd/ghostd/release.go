package main

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/SamGhosted/SENTINEL/ghost/internal/threatintel"
)

// releaseDomain separates release signatures from every other use of a key.
const releaseDomain = "ghost/release-sums/v1\x00"

// cmdRelease signs and verifies a release (docs/ghost/VERSIONS.md):
//
//	ghostd release sign   -sums SHA256SUMS -key KEY -key-id ID     -> SHA256SUMS.sig
//	ghostd release verify -sums SHA256SUMS -trust TRUST.json [-dir DIR]
//
// The signature covers the checksum list; verify checks the signature with
// a trusted key (never one the release names for itself), then the
// SHA-256 of every file listed. Keys: ghostd intel keygen (same format).
func cmdRelease(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || (args[0] != "sign" && args[0] != "verify") {
		fmt.Fprintln(stderr, "usage: ghostd release sign -sums FILE -key KEY -key-id ID | verify -sums FILE -trust TRUST.json [-dir DIR]")
		return exitUsage
	}
	fs := newFlags("release "+args[0], stderr)
	sums := fs.String("sums", "SHA256SUMS", "checksum `file` (sha256sum format)")
	key := fs.String("key", "", "signing key `file` (sign)")
	keyID := fs.String("key-id", "", "key identifier (sign)")
	trust := fs.String("trust", "", "trusted keys `file` (verify)")
	dir := fs.String("dir", "", "directory of the files (verify; default: the checksum file's)")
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
		sig := map[string]string{"key_id": *keyID, "signature": base64.StdEncoding.EncodeToString(ed25519.Sign(priv, append([]byte(releaseDomain), raw...)))}
		b, _ := json.Marshal(sig)
		if err := os.WriteFile(*sums+".sig", append(b, '\n'), 0o644); err != nil { // #nosec G306 -- public signature
			return fail(stderr, err)
		}
		fmt.Fprintf(stdout, "signed %s with %s -> %s.sig\n", *sums, *keyID, *sums)
		return exitOK
	}
	t, err := readTrust(*trust)
	if err != nil {
		return fail(stderr, err)
	}
	if err := verifyRelease(raw, *sums+".sig", t, orDir(*dir, filepath.Dir(*sums)), stdout); err != nil {
		return fail(stderr, err)
	}
	return exitOK
}

func orDir(d, def string) string {
	if d == "" {
		return def
	}
	return d
}

func verifyRelease(sums []byte, sigPath string, t threatintel.Trusted, dir string, stdout io.Writer) error {
	sb, err := os.ReadFile(sigPath)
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
	pub, ok := t[sig.KeyID]
	s, err := base64.StdEncoding.DecodeString(sig.Signature)
	if !ok || err != nil || !ed25519.Verify(pub, append([]byte(releaseDomain), sums...), s) {
		return errors.New("the release signature does not verify against a trusted key: do not install")
	}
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
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return err
		}
		sum := sha256.Sum256(b)
		if hex.EncodeToString(sum[:]) != strings.ToLower(f[0]) {
			return fmt.Errorf("%s: checksum mismatch: do not install", name)
		}
		n++
	}
	if n == 0 {
		return errors.New("no file listed")
	}
	fmt.Fprintf(stdout, "release verified: signature by %s, %d file(s) intact\n", sig.KeyID, n)
	return nil
}
