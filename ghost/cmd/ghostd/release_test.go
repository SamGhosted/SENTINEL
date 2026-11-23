package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReleaseSignVerify(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "ghostd-linux-amd64")
	_ = os.WriteFile(bin, []byte("binary"), 0o755)
	sum := sha256.Sum256([]byte("binary"))
	sums := filepath.Join(dir, "SHA256SUMS")
	_ = os.WriteFile(sums, []byte(hex.EncodeToString(sum[:])+"  ghostd-linux-amd64\n"), 0o644)
	key, trust := filepath.Join(dir, "k"), filepath.Join(dir, "trust.json")
	if code := intelKeygen([]string{"-out", key, "-pub", trust, "-key-id", "rel-1"}, io.Discard, io.Discard); code != exitOK {
		t.Fatal("keygen")
	}
	if code := cmdRelease([]string{"sign", "-sums", sums, "-key", key, "-key-id", "rel-1"}, io.Discard, io.Discard); code != exitOK {
		t.Fatal("sign")
	}
	var out, errb bytes.Buffer
	if code := cmdRelease([]string{"verify", "-sums", sums, "-trust", trust}, &out, &errb); code != exitOK || !strings.Contains(out.String(), "1 file(s) intact") {
		t.Fatalf("verify: %s %s", out.String(), errb.String())
	}
	_ = os.WriteFile(bin, []byte("binary, tampered"), 0o755)
	errb.Reset()
	if code := cmdRelease([]string{"verify", "-sums", sums, "-trust", trust}, io.Discard, &errb); code == exitOK || !strings.Contains(errb.String(), "mismatch") {
		t.Fatalf("tampered binary accepted: %s", errb.String())
	}
	_ = os.WriteFile(bin, []byte("binary"), 0o755)
	_ = os.WriteFile(sums, []byte(strings.Repeat("0", 64)+"  ghostd-linux-amd64\n"), 0o644)
	errb.Reset()
	if code := cmdRelease([]string{"verify", "-sums", sums, "-trust", trust}, io.Discard, &errb); code == exitOK || !strings.Contains(errb.String(), "signature does not verify") {
		t.Fatalf("altered checksum list accepted: %s", errb.String())
	}
}
