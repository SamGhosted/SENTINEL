// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package audit

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// Fuzz targets for every decoder that reads attacker-controlled input. Run
// each with e.g. `go test -run '^$' -fuzz FuzzDecodeProof -fuzztime 60s`.

func seedLedger(f *testing.F) (dir string, s *Ed25519Signer) {
	dir, s = build(f, 6, 3, true) // two checkpoints
	return dir, s
}

func FuzzDecodeEntry(f *testing.F) {
	dir, _ := seedLedger(f)
	for _, l := range readFileLines(f, seg(dir, 1)) {
		f.Add([]byte(l))
	}
	f.Fuzz(func(t *testing.T, line []byte) {
		var w entryWire
		if decodeStrict(line, &w) != nil {
			return
		}
		again, err := json.Marshal(w)
		if err != nil || !bytes.Equal(again, line) {
			t.Fatalf("accepted a non-canonical line: %q", line)
		}
		e := w.entry()
		_ = entryHash(e.Seq, e.PrevHash, e.Event)
		_ = checkStoredEvent(e.Event)
	})
}

func FuzzEntryJSON(f *testing.F) {
	dir, _ := seedLedger(f)
	for _, l := range readFileLines(f, seg(dir, 1)) {
		f.Add([]byte(l))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		var e Entry
		if json.Unmarshal(data, &e) != nil {
			return
		}
		var compact bytes.Buffer
		if err := json.Compact(&compact, data); err != nil {
			t.Fatal(err)
		}
		again, err := json.Marshal(e)
		if err != nil || !bytes.Equal(again, compact.Bytes()) {
			t.Fatalf("accepted a non-canonical entry: %q", data)
		}
	})
}

func FuzzDecodeCheckpoint(f *testing.F) {
	dir, s := seedLedger(f)
	for _, l := range readFileLines(f, filepath.Join(dir, checkpointsFile)) {
		f.Add([]byte(l))
	}
	ring, _ := newKeyring(keys(s))
	f.Fuzz(func(t *testing.T, data []byte) {
		var c Checkpoint
		if json.Unmarshal(data, &c) != nil {
			return
		}
		var compact bytes.Buffer
		if err := json.Compact(&compact, data); err != nil {
			t.Fatal(err)
		}
		again, err := json.Marshal(c)
		if err != nil || !bytes.Equal(again, compact.Bytes()) {
			t.Fatalf("accepted a non-canonical checkpoint: %q", data)
		}
		_ = checkSignature(c, ring)
	})
}

func FuzzDecodeProof(f *testing.F) {
	dir, s := seedLedger(f)
	for seq := uint64(1); seq <= 6; seq++ {
		p, err := Prove(dir, seq)
		if err != nil {
			f.Fatal(err)
		}
		b, _ := json.Marshal(p)
		f.Add(b)
	}
	ks := keys(s)
	f.Fuzz(func(t *testing.T, data []byte) {
		var p InclusionProof
		if json.Unmarshal(data, &p) != nil {
			return
		}
		var compact bytes.Buffer
		if err := json.Compact(&compact, data); err != nil {
			t.Fatal(err)
		}
		again, err := json.Marshal(p)
		if err != nil || !bytes.Equal(again, compact.Bytes()) {
			t.Fatalf("accepted a non-canonical proof: %q", data)
		}
		_ = VerifyInclusion(p, ks) // must not panic
	})
}

func FuzzVerifySegment(f *testing.F) {
	src, s := seedLedger(f)
	seg1, _ := os.ReadFile(seg(src, 1))
	seg5, _ := os.ReadFile(seg(src, 5))
	seg1 = append(seg1, seg5...) // one segment may hold every entry
	cps, _ := os.ReadFile(filepath.Join(src, checkpointsFile))
	f.Add(seg1, cps)
	f.Add(seg1, []byte(nil))
	f.Add([]byte("{}\n"), cps)
	ks := keys(s)
	f.Fuzz(func(t *testing.T, segment, checkpoints []byte) {
		dir := t.TempDir()
		os.WriteFile(seg(dir, 1), segment, 0o600)
		os.WriteFile(filepath.Join(dir, checkpointsFile), checkpoints, 0o600)
		r, err := Verify(dir, ks)
		if err != nil {
			return
		}
		if r.CheckpointedThrough > r.Entries {
			t.Fatalf("inconsistent report %+v", r)
		}
		// Anything Verify accepts, Open accepts too, and proofs verify.
		l, err := OpenFileLedger(dir, Options{VerifyKeys: ks})
		if err != nil {
			t.Fatalf("verified ledger refused by Open: %v", err)
		}
		l.Close()
		for seq := uint64(1); seq <= r.CheckpointedThrough; seq++ {
			p, err := Prove(dir, seq)
			if err != nil {
				t.Fatal(err)
			}
			if err := VerifyInclusion(p, ks); err != nil {
				t.Fatalf("seq %d: %v", seq, err)
			}
		}
	})
}

func FuzzRootFromPath(f *testing.F) {
	f.Add(uint64(0), uint64(1), []byte{})
	f.Add(uint64(2), uint64(5), bytes.Repeat([]byte{7}, 96))
	f.Fuzz(func(t *testing.T, idx, size uint64, raw []byte) {
		path := make([][32]byte, len(raw)/32)
		for i := range path {
			copy(path[i][:], raw[i*32:])
		}
		_, _ = rootFromPath(idx, size, [32]byte{1}, path) // must not panic
		// Honest paths always verify.
		n := int(size%64) + 1
		m := int(idx % uint64(n))
		leaves := make([][32]byte, n)
		for i := range leaves {
			leaves[i][0], leaves[i][1] = byte(i), byte(len(raw))
		}
		root, ok := rootFromPath(uint64(m), uint64(n), leaves[m], merklePath(m, leaves))
		if !ok || root != merkleRoot(leaves) {
			t.Fatalf("honest path rejected: leaf %d of %d", m, n)
		}
	})
}
