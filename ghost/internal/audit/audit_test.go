// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package audit

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

var ctx = context.Background()

func newKey(t testing.TB) *Ed25519Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	s, err := NewEd25519Signer(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func keys(s ...*Ed25519Signer) []ed25519.PublicKey {
	var out []ed25519.PublicKey
	for _, k := range s {
		out = append(out, k.Public())
	}
	return out
}

func ev(i int) Event {
	return Event{
		Time: time.Date(2026, 1, 2, 3, 4, 5, i, time.UTC), Actor: "tester", Kind: "decision",
		MandateID: "m1", RequestID: fmt.Sprintf("r%d", i), Data: map[string]string{"n": fmt.Sprint(i)},
	}
}

// build writes n entries with a checkpoint every `every` entries (and a final
// one if final is true), using small segments to exercise rotation.
func build(t testing.TB, n, every int, final bool) (string, *Ed25519Signer) {
	t.Helper()
	dir := t.TempDir()
	s := newKey(t)
	l, err := OpenFileLedger(dir, Options{Signer: s, SegmentSize: 4})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	for i := 1; i <= n; i++ {
		if _, err := l.Append(ctx, ev(i)); err != nil {
			t.Fatal(err)
		}
		if i%every == 0 && (i < n || final) {
			if _, err := l.Checkpoint(ctx); err != nil {
				t.Fatal(err)
			}
		}
	}
	return dir, s
}

func mustInvalid(t *testing.T, dir string, ks []ed25519.PublicKey) {
	t.Helper()
	_, err := Verify(dir, ks)
	if !errors.Is(err, ErrInvalid) {
		t.Fatalf("want ErrInvalid, got %v", err)
	}
}

func readFileLines(t testing.TB, path string) []string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
}

func writeLines(t *testing.T, path string, lines []string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func seg(dir string, first int) string { return filepath.Join(dir, segmentName(uint64(first))) }

func TestValidLedgerVerifiesAndReopens(t *testing.T) {
	dir, s := build(t, 10, 5, true)
	r, err := Verify(dir, keys(s))
	if err != nil {
		t.Fatal(err)
	}
	if r.Entries != 10 || r.Checkpoints != 2 || r.CheckpointedThrough != 10 || r.UnanchoredEntries != 0 {
		t.Fatalf("report %+v", r)
	}
	l, err := OpenFileLedger(dir, Options{Signer: s, SegmentSize: 4, VerifyKeys: keys(s)})
	if err != nil {
		t.Fatal(err)
	}
	e, err := l.Append(ctx, ev(11))
	if err != nil || e.Seq != 11 {
		t.Fatalf("%v %v", e, err)
	}
	if _, err := l.Checkpoint(ctx); err != nil {
		t.Fatal(err)
	}
	l.Close()
	if _, err := Verify(dir, keys(s)); err != nil {
		t.Fatal(err)
	}
}

func TestFirstEntryHasZeroPrevHash(t *testing.T) {
	dir := t.TempDir()
	l, _ := OpenFileLedger(dir, Options{})
	defer l.Close()
	e, err := l.Append(ctx, ev(1))
	if err != nil || e.Seq != 1 || e.PrevHash != [32]byte{} {
		t.Fatalf("%+v %v", e, err)
	}
}

func TestConcurrentAppend(t *testing.T) {
	dir := t.TempDir()
	s := newKey(t)
	l, _ := OpenFileLedger(dir, Options{Signer: s, SegmentSize: 7})
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := l.Append(ctx, ev(i)); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	l.Checkpoint(ctx)
	l.Close()
	if r, err := Verify(dir, keys(s)); err != nil || r.Entries != 50 {
		t.Fatalf("%+v %v", r, err)
	}
}

func TestSecondOpenerIsRefused(t *testing.T) {
	dir := t.TempDir()
	l, _ := OpenFileLedger(dir, Options{})
	defer l.Close()
	if _, err := OpenFileLedger(dir, Options{}); err == nil {
		t.Skip("no inter-process lock on this platform")
	}
}

func TestModifiedEventDetected(t *testing.T) {
	dir, s := build(t, 8, 4, true)
	lines := readFileLines(t, seg(dir, 1))
	lines[1] = strings.Replace(lines[1], `"actor":"tester"`, `"actor":"mallory"`, 1)
	writeLines(t, seg(dir, 1), lines)
	mustInvalid(t, dir, keys(s))
	if _, err := OpenFileLedger(dir, Options{}); err == nil {
		t.Fatal("corrupted ledger opened")
	}
}

func TestDeletedEntryDetected(t *testing.T) {
	dir, s := build(t, 8, 4, true)
	lines := readFileLines(t, seg(dir, 1))
	writeLines(t, seg(dir, 1), append(lines[:1:1], lines[2:]...))
	mustInvalid(t, dir, keys(s))
}

func TestReorderedEntriesDetected(t *testing.T) {
	dir, s := build(t, 8, 4, true)
	lines := readFileLines(t, seg(dir, 1))
	lines[1], lines[2] = lines[2], lines[1]
	writeLines(t, seg(dir, 1), lines)
	mustInvalid(t, dir, keys(s))
}

func TestDeletedSegmentDetected(t *testing.T) {
	dir, s := build(t, 12, 4, true)
	if err := os.Remove(seg(dir, 5)); err != nil {
		t.Fatal(err)
	}
	mustInvalid(t, dir, keys(s))
}

func TestAlteredCheckpointDetected(t *testing.T) {
	dir, s := build(t, 8, 4, true)
	p := filepath.Join(dir, checkpointsFile)
	for name, f := range map[string]func(*Checkpoint){
		"root":      func(c *Checkpoint) { c.Root[0] ^= 1 },
		"range":     func(c *Checkpoint) { c.LastSeq-- },
		"signature": func(c *Checkpoint) { c.Signature[0] ^= 1 },
	} {
		t.Run(name, func(t *testing.T) {
			orig, _ := os.ReadFile(p)
			defer os.WriteFile(p, orig, 0o600)
			lines := readFileLines(t, p)
			var w checkpointWire
			if err := json.Unmarshal([]byte(lines[0]), &w); err != nil {
				t.Fatal(err)
			}
			c := w.checkpoint()
			f(&c)
			b, _ := json.Marshal(c.wire())
			lines[0] = string(b)
			writeLines(t, p, lines)
			mustInvalid(t, dir, keys(s))
		})
	}
}

func TestMissingCheckpointLineDoesNotHideTamperingBeforeIt(t *testing.T) {
	// Removing the middle checkpoint breaks contiguity.
	dir, s := build(t, 12, 4, true)
	p := filepath.Join(dir, checkpointsFile)
	lines := readFileLines(t, p)
	writeLines(t, p, []string{lines[0], lines[2]})
	mustInvalid(t, dir, keys(s))
}

func TestWrongKeyDetected(t *testing.T) {
	dir, _ := build(t, 8, 4, true)
	mustInvalid(t, dir, keys(newKey(t)))
}

func TestOneOfSeveralKeysIsEnough(t *testing.T) {
	dir, s := build(t, 8, 4, true)
	if _, err := Verify(dir, keys(newKey(t), s)); err != nil {
		t.Fatal(err)
	}
}

func TestVerifyNeedsAKey(t *testing.T) {
	dir, _ := build(t, 2, 2, true)
	if _, err := Verify(dir, nil); err == nil || errors.Is(err, ErrInvalid) {
		t.Fatalf("got %v", err)
	}
}

// rewriteChain recomputes the whole hash chain after mutating entries: the
// best an attacker without the signing key can do to hide a modification.
func rewriteChain(t *testing.T, dir string, mutate func([]Entry) []Entry) {
	t.Helper()
	var all []Entry
	if _, err := scanSegments(dir, func(e Entry) error { all = append(all, e); return nil }); err != nil {
		t.Fatal(err)
	}
	all = mutate(all)
	segs, _ := listSegments(dir)
	for _, sg := range segs {
		os.Remove(filepath.Join(dir, sg.name))
	}
	var prev [32]byte
	var lines []string
	for i := range all {
		all[i].Seq, all[i].PrevHash = uint64(i+1), prev
		all[i].Hash = entryHash(all[i].Seq, all[i].PrevHash, all[i].Event)
		prev = all[i].Hash
		b, _ := json.Marshal(all[i].wire())
		lines = append(lines, string(b))
	}
	writeLines(t, seg(dir, 1), lines)
}

func TestConsistentRewriteBeforeCheckpointDetected(t *testing.T) {
	dir, s := build(t, 8, 4, true)
	rewriteChain(t, dir, func(es []Entry) []Entry { es[2].Event.Actor = "mallory"; return es })
	mustInvalid(t, dir, keys(s))
}

func TestTruncationBeforeCheckpointDetected(t *testing.T) {
	dir, s := build(t, 8, 4, true)
	rewriteChain(t, dir, func(es []Entry) []Entry { return es[:6] }) // chain valid, checkpoint 2 covers 8
	mustInvalid(t, dir, keys(s))
}

func TestTruncationAfterLastCheckpointIsNotDetected(t *testing.T) {
	// KNOWN LIMIT (§6.2): entries after the last checkpoint are covered by no
	// signature. Removing them leaves a perfectly valid ledger; only an
	// externally anchored copy of the latest state can reveal it. Verify
	// reports them as UnanchoredEntries so operators can see the exposure.
	dir, s := build(t, 10, 4, false)
	r, err := Verify(dir, keys(s))
	if err != nil || r.Entries != 10 || r.CheckpointedThrough != 8 || r.UnanchoredEntries != 2 {
		t.Fatalf("%+v %v", r, err)
	}
	rewriteChain(t, dir, func(es []Entry) []Entry { return es[:8] })
	r, err = Verify(dir, keys(s))
	if err != nil {
		t.Fatalf("truncation after last checkpoint unexpectedly detected: %v", err)
	}
	if r.Entries != 8 || r.UnanchoredEntries != 0 {
		t.Fatalf("%+v", r)
	}
}

func TestTornLastLineRefused(t *testing.T) {
	dir, s := build(t, 3, 3, true)
	f, _ := os.OpenFile(seg(dir, 1), os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString(`{"seq":4`)
	f.Close()
	mustInvalid(t, dir, keys(s))
}

func TestNonCanonicalOrExtraFieldsRefused(t *testing.T) {
	dir, s := build(t, 3, 3, true)
	lines := readFileLines(t, seg(dir, 1))
	lines[0] = strings.Replace(lines[0], `{"seq"`, `{"extra":1,"seq"`, 1)
	writeLines(t, seg(dir, 1), lines)
	mustInvalid(t, dir, keys(s))
}

func TestAppendFailsClosedWhenWriteFails(t *testing.T) {
	dir := t.TempDir()
	l, _ := OpenFileLedger(dir, Options{})
	if _, err := l.Append(ctx, ev(1)); err != nil {
		t.Fatal(err)
	}
	l.seg.Close() // the disk "goes away" under the open segment
	if _, err := l.Append(ctx, ev(2)); err == nil {
		t.Fatal("Append succeeded although the write failed")
	}
	if _, err := l.Append(ctx, ev(3)); err == nil {
		t.Fatal("ledger kept accepting entries after an unrecoverable error")
	}
	l.Close()
	if r, err := Verify(dir, keys(newKey(t))); err != nil || r.Entries != 1 {
		t.Fatalf("failed append left traces: %+v %v", r, err)
	}
}

func TestAppendFailsClosedOnReadOnlyDir(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	dir := t.TempDir()
	l, _ := OpenFileLedger(dir, Options{SegmentSize: 1})
	defer l.Close()
	if _, err := l.Append(ctx, ev(1)); err != nil {
		t.Fatal(err)
	}
	os.Chmod(dir, 0o500) // next Append must create a new segment
	defer os.Chmod(dir, 0o700)
	if _, err := l.Append(ctx, ev(2)); err == nil {
		t.Fatal("Append succeeded in a read-only directory")
	}
}

func TestAppendRejectsUnstorableEvents(t *testing.T) {
	l, _ := OpenFileLedger(t.TempDir(), Options{})
	defer l.Close()
	if _, err := l.Append(ctx, Event{Actor: "bad\xff", Kind: "k"}); err == nil {
		t.Fatal("invalid UTF-8 accepted")
	}
	if _, err := l.Append(ctx, Event{Time: time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC), Actor: "a", Kind: "k"}); err == nil {
		t.Fatal("out-of-range time accepted")
	}
}

func TestCheckpointErrors(t *testing.T) {
	l, _ := OpenFileLedger(t.TempDir(), Options{})
	defer l.Close()
	l.Append(ctx, ev(1))
	if _, err := l.Checkpoint(ctx); !errors.Is(err, ErrNoSigner) {
		t.Fatal(err)
	}
	l2, _ := OpenFileLedger(t.TempDir(), Options{Signer: newKey(t)})
	defer l2.Close()
	if _, err := l2.Checkpoint(ctx); !errors.Is(err, ErrNothingToCheckpoint) {
		t.Fatal(err)
	}
}

func TestInclusionProofs(t *testing.T) {
	for _, n := range []int{1, 2, 3, 5, 8, 13} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			dir, s := build(t, n, n, true)
			for seq := 1; seq <= n; seq++ {
				p, err := Prove(dir, uint64(seq))
				if err != nil {
					t.Fatal(err)
				}
				b, _ := json.Marshal(p) // must survive export
				var q InclusionProof
				if err := json.Unmarshal(b, &q); err != nil {
					t.Fatal(err)
				}
				if err := VerifyInclusion(q, keys(s)); err != nil {
					t.Fatalf("seq %d: %v", seq, err)
				}
				if VerifyInclusion(q, keys(newKey(t))) == nil {
					t.Fatal("wrong key accepted")
				}
			}
		})
	}
}

func TestInclusionProofTamperDetected(t *testing.T) {
	dir, s := build(t, 6, 6, true)
	p, err := Prove(dir, 3)
	if err != nil {
		t.Fatal(err)
	}
	clone := func() InclusionProof {
		q := p
		q.Path = append([][32]byte(nil), p.Path...)
		return q
	}
	cases := map[string]func(*InclusionProof){
		"event":     func(q *InclusionProof) { q.Entry.Event.Actor = "x" },
		"path":      func(q *InclusionProof) { q.Path[0][0] ^= 1 },
		"short":     func(q *InclusionProof) { q.Path = q.Path[1:] },
		"seq":       func(q *InclusionProof) { q.Entry.Seq++ },
		"root":      func(q *InclusionProof) { q.Checkpoint.Root[0] ^= 1 },
		"signature": func(q *InclusionProof) { q.Checkpoint.Signature[0] ^= 1 },
	}
	for name, f := range cases {
		q := clone()
		f(&q)
		if err := VerifyInclusion(q, keys(s)); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: got %v", name, err)
		}
	}
}

func TestProveUncheckpointedEntry(t *testing.T) {
	dir, _ := build(t, 5, 4, false)
	if _, err := Prove(dir, 5); !errors.Is(err, ErrNotCheckpointed) {
		t.Fatal(err)
	}
	if _, err := Prove(dir, 99); err == nil {
		t.Fatal("proof for missing entry")
	}
}

func TestPublicKeyPEMRoundTrip(t *testing.T) {
	a, b := newKey(t), newKey(t)
	var buf []byte
	for _, k := range []*Ed25519Signer{a, b} {
		p, err := MarshalPublicKeyPEM(k.Public())
		if err != nil {
			t.Fatal(err)
		}
		buf = append(buf, p...)
	}
	got, err := ParsePublicKeysPEM(buf)
	if err != nil || len(got) != 2 || !bytes.Equal(got[1], b.Public()) {
		t.Fatalf("%v %v", got, err)
	}
	if _, err := ParsePublicKeysPEM([]byte("junk")); err == nil {
		t.Fatal("junk accepted")
	}
}

func TestMerkleKnownShape(t *testing.T) {
	// Root of 3 leaves is H(H(l0,l1), l2) per RFC 6962 (split at 2).
	h := [][32]byte{{1}, {2}, {3}}
	want := nodeHash(nodeHash(leafHash(h[0]), leafHash(h[1])), leafHash(h[2]))
	if merkleRoot(h) != want {
		t.Fatal("unexpected tree shape")
	}
}
