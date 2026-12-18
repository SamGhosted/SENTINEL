// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package audit

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
)

// Regression tests from the adversarial review of the ledger.

func TestNonUTCOffsetRefused(t *testing.T) {
	// "+01:00" denotes the same instant, hence the same hash, but different
	// bytes: the on-disk form would no longer be unique.
	dir, s := build(t, 1, 1, true)
	lines := readFileLines(t, seg(dir, 1))
	lines[0] = strings.Replace(lines[0], `"2026-01-02T03:04:05.000000001Z"`, `"2026-01-02T04:04:05.000000001+01:00"`, 1)
	writeLines(t, seg(dir, 1), lines)
	mustInvalid(t, dir, keys(s))
}

func TestGiantLineRefused(t *testing.T) {
	dir, s := build(t, 1, 1, true)
	f, _ := os.OpenFile(seg(dir, 1), os.O_APPEND|os.O_WRONLY, 0)
	f.Write(bytes.Repeat([]byte("x"), MaxLineSize+1))
	f.Write([]byte("\n"))
	f.Close()
	_, err := Verify(dir, keys(s))
	if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "longer than") {
		t.Fatalf("got %v", err)
	}
}

func TestAppendRejectsOversizedEvent(t *testing.T) {
	dir := t.TempDir()
	l, _ := OpenFileLedger(dir, Options{})
	defer l.Close()
	if _, err := l.Append(ctx, Event{Actor: strings.Repeat("a", MaxLineSize), Kind: "k"}); err == nil {
		t.Fatal("oversized event accepted")
	}
	if _, err := l.Append(ctx, ev(1)); err != nil {
		t.Fatalf("ledger unusable after a rejected event: %v", err)
	}
}

func TestSymlinksRefused(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks")
	}
	t.Run("checkpoints read", func(t *testing.T) {
		dir, s := build(t, 4, 4, true)
		cp := filepath.Join(dir, checkpointsFile)
		real := filepath.Join(t.TempDir(), "elsewhere")
		os.Rename(cp, real)
		os.Symlink(real, cp)
		mustInvalid(t, dir, keys(s))
	})
	t.Run("segment", func(t *testing.T) {
		dir, s := build(t, 4, 4, true)
		real := filepath.Join(t.TempDir(), "elsewhere")
		os.Rename(seg(dir, 1), real)
		os.Symlink(real, seg(dir, 1))
		mustInvalid(t, dir, keys(s))
	})
	t.Run("checkpoint write", func(t *testing.T) {
		dir := t.TempDir()
		s := newKey(t)
		l, err := OpenFileLedger(dir, Options{Signer: s})
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		l.Append(ctx, ev(1))
		victim := filepath.Join(t.TempDir(), "victim")
		os.WriteFile(victim, nil, 0o600)
		os.Symlink(victim, filepath.Join(dir, checkpointsFile))
		if _, err := l.Checkpoint(ctx); err == nil {
			t.Fatal("checkpoint written through a symlink")
		}
		if b, _ := os.ReadFile(victim); len(b) != 0 {
			t.Fatal("link target modified")
		}
	})
}

// forgeHistory rewrites the entries and re-signs every checkpoint with a key
// the attacker controls.
func forgeHistory(t *testing.T, dir string, attacker *Ed25519Signer) {
	t.Helper()
	cps, _ := readCheckpoints(dir)
	rewriteChain(t, dir, func(es []Entry) []Entry { es[0].Event.Actor = "mallory"; return es })
	st, err := scanSegments(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, c := range cps {
		c.Root, c.KeyID = merkleRoot(st.leaves[c.FirstSeq-1:c.LastSeq]), attacker.KeyID()
		c.Signature, _ = attacker.Sign(checkpointDigest(c))
		b, _ := json.Marshal(c)
		lines = append(lines, string(b))
	}
	writeLines(t, filepath.Join(dir, checkpointsFile), lines)
}

func TestOpenRefusesHistoryForgedWithAnotherKey(t *testing.T) {
	// Before the fix Open skipped signatures without VerifyKeys: the real
	// signer would then have extended, and signed, a forged history.
	dir, s := build(t, 4, 4, true)
	forgeHistory(t, dir, newKey(t))
	l, err := OpenFileLedger(dir, Options{Signer: s})
	if err == nil {
		l.Close()
		t.Fatal("forged ledger reopened")
	}
	if !errors.Is(err, ErrInvalid) {
		t.Fatalf("got %v", err)
	}
}

type opaqueSigner struct{ s *Ed25519Signer }

func (o opaqueSigner) KeyID() string                 { return o.s.KeyID() }
func (o opaqueSigner) Sign(d []byte) ([]byte, error) { return o.s.Sign(d) }

type brokenSigner struct{ opaqueSigner }

func (b brokenSigner) Sign(d []byte) ([]byte, error) {
	sig, _ := b.s.Sign(d)
	sig[0] ^= 1
	return sig, nil
}

func TestSignerKeyRequirements(t *testing.T) {
	s, other := newKey(t), newKey(t)
	if _, err := OpenFileLedger(t.TempDir(), Options{Signer: opaqueSigner{s}}); err == nil {
		t.Fatal("signer without any verification key accepted")
	}
	if _, err := OpenFileLedger(t.TempDir(), Options{Signer: opaqueSigner{s}, VerifyKeys: keys(other)}); err == nil {
		t.Fatal("signer whose key is not trusted accepted")
	}
	l, err := OpenFileLedger(t.TempDir(), Options{Signer: opaqueSigner{s}, VerifyKeys: keys(s)})
	if err != nil {
		t.Fatal(err)
	}
	l.Close()
	if _, err := OpenFileLedger(t.TempDir(), Options{VerifyKeys: []ed25519.PublicKey{{1, 2}}}); err == nil {
		t.Fatal("malformed key accepted")
	}
}

func TestFaultySignerWritesNothing(t *testing.T) {
	dir := t.TempDir()
	s := newKey(t)
	l, err := OpenFileLedger(dir, Options{Signer: brokenSigner{opaqueSigner{s}}, VerifyKeys: keys(s)})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	l.Append(ctx, ev(1))
	if _, err := l.Checkpoint(ctx); err == nil {
		t.Fatal("unverifiable checkpoint accepted")
	}
	if r, err := Verify(dir, keys(s)); err != nil || r.Checkpoints != 0 {
		t.Fatalf("%+v %v", r, err)
	}
}

func TestMalformedKeysDoNotPanic(t *testing.T) {
	dir, _ := build(t, 2, 2, true)
	bad := []ed25519.PublicKey{{1, 2, 3}}
	if _, err := Verify(dir, bad); err == nil {
		t.Fatal("Verify accepted a malformed key")
	}
	p, _ := Prove(dir, 1)
	if err := VerifyInclusion(p, bad); err == nil {
		t.Fatal("VerifyInclusion accepted a malformed key")
	}
}

func TestAnchorsDetectTruncationWithCheckpoints(t *testing.T) {
	// The operator drops the last batch AND its checkpoint: Verify alone
	// cannot tell, the client's anchored copy can.
	dir, s := build(t, 8, 4, true)
	anchors, _ := readCheckpoints(dir)
	if r, err := VerifyAnchored(dir, keys(s), anchors); err != nil || r.Anchors != 2 {
		t.Fatalf("%+v %v", r, err)
	}
	rewriteChain(t, dir, func(es []Entry) []Entry { return es[:4] })
	lines := readFileLines(t, filepath.Join(dir, checkpointsFile))
	writeLines(t, filepath.Join(dir, checkpointsFile), lines[:1])
	if _, err := Verify(dir, keys(s)); err != nil {
		t.Fatalf("baseline: %v", err)
	}
	if _, err := VerifyAnchored(dir, keys(s), anchors); !errors.Is(err, ErrInvalid) {
		t.Fatalf("got %v", err)
	}
	// A forged anchor is no anchor.
	fake := anchors[0]
	fake.Root[0] ^= 1
	if _, err := VerifyAnchored(dir, keys(s), []Checkpoint{fake}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("got %v", err)
	}
}

func TestStrictProofDecoding(t *testing.T) {
	dir, s := build(t, 3, 3, true)
	p, _ := Prove(dir, 2)
	b, _ := json.Marshal(p)
	var indented bytes.Buffer
	json.Indent(&indented, b, "", "  ")
	var q InclusionProof
	if err := json.Unmarshal(indented.Bytes(), &q); err != nil || VerifyInclusion(q, keys(s)) != nil {
		t.Fatalf("pretty-printed proof refused: %v", err)
	}
	for name, mut := range map[string]func(string) string{
		"duplicate key": func(x string) string {
			return strings.Replace(x, `"actor":"tester"`, `"actor":"tester","actor":"tester"`, 1)
		},
		"case-folded key": func(x string) string { return strings.Replace(x, `"actor"`, `"ACTOR"`, 1) },
		"unknown field":   func(x string) string { return strings.Replace(x, `{"entry"`, `{"x":1,"entry"`, 1) },
		"escaped char":    func(x string) string { return strings.Replace(x, `"tester"`, `"\u0074ester"`, 1) },
		"upper hex":       upperRoot,
		"non-UTC time":    func(x string) string { return strings.Replace(x, `03:04:05.000000002Z`, `04:04:05.000000002+01:00`, 1) },
	} {
		mutated := mut(string(b))
		if mutated == string(b) {
			t.Fatalf("%s: mutation did not apply", name)
		}
		var q InclusionProof
		if err := json.Unmarshal([]byte(mutated), &q); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: got %v", name, err)
		}
	}
}

func upperRoot(x string) string {
	i := strings.Index(x, `"root":"`) + len(`"root":"`)
	return x[:i] + strings.ToUpper(x[i:i+64]) + x[i+64:]
}

func TestLiveVerificationSeesNoPhantomTruncation(t *testing.T) {
	// Checkpoints are read before segments, so a reader racing the writer
	// never sees a checkpoint beyond the entries it read.
	dir := t.TempDir()
	s := newKey(t)
	l, err := OpenFileLedger(dir, Options{Signer: s, SegmentSize: 3})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 1; i <= 100; i++ {
			l.Append(ctx, ev(i))
			l.Checkpoint(ctx)
		}
	}()
	for i := 0; i < 100; i++ {
		if _, err := Verify(dir, keys(s)); err != nil && strings.Contains(err.Error(), "ledger ends at") {
			t.Fatalf("phantom truncation: %v", err)
		}
	}
	wg.Wait()
}
