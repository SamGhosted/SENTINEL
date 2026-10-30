package audit

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

const (
	segmentPrefix   = "segment-"
	segmentSuffix   = ".jsonl"
	checkpointsFile = "checkpoints.jsonl"
)

var (
	// ErrInvalid is wrapped by every error that means "the ledger content is
	// not trustworthy", as opposed to an I/O or usage error.
	ErrInvalid = errors.New("audit: ledger invalid")
	// ErrNotCheckpointed is returned by Prove for an entry that no signed
	// checkpoint covers yet.
	ErrNotCheckpointed = errors.New("audit: entry not covered by a checkpoint yet")
)

func invalidf(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, args...))
}

func segmentName(first uint64) string {
	return fmt.Sprintf("%s%020d%s", segmentPrefix, first, segmentSuffix)
}

// Report summarises a successful verification.
type Report struct {
	Entries     uint64 // entries in the ledger
	Checkpoints int    // signed checkpoints, all verified
	// CheckpointedThrough is the last sequence number covered by a checkpoint.
	CheckpointedThrough uint64
	// UnanchoredEntries are entries after the last checkpoint. Nothing signed
	// covers them: truncating them is undetectable (see package tests).
	UnanchoredEntries uint64
}

// state is what a full scan of a ledger directory yields.
type state struct {
	count       uint64
	lastHash    [32]byte
	leaves      [][32]byte // entry hash per seq (index seq-1)
	checkpoints []Checkpoint
	lastSegment string // empty when there is no segment
	lastSegN    int    // entries in the last segment
}

type keyring map[string]ed25519.PublicKey

func newKeyring(keys []ed25519.PublicKey) keyring {
	r := keyring{}
	for _, k := range keys {
		r[KeyIDOf(k)] = k
	}
	return r
}

// Verify independently checks a ledger directory: hash chain, entry hashes,
// sequence continuity, Merkle roots and checkpoint signatures against the
// given public keys. It trusts nothing in the directory. An error wrapping
// ErrInvalid means the ledger is not trustworthy; any other error is an I/O
// problem and says nothing about validity.
func Verify(dir string, keys []ed25519.PublicKey) (Report, error) {
	if len(keys) == 0 {
		return Report{}, errors.New("audit: at least one public key is required")
	}
	st, err := verifyDir(dir, newKeyring(keys), nil)
	if err != nil {
		return Report{}, err
	}
	r := Report{Entries: st.count, Checkpoints: len(st.checkpoints)}
	if n := len(st.checkpoints); n > 0 {
		r.CheckpointedThrough = st.checkpoints[n-1].LastSeq
	}
	r.UnanchoredEntries = st.count - r.CheckpointedThrough
	return r, nil
}

// verifyDir scans dir. ring may be nil to skip signature checks (used when
// reopening a ledger without keys; structure and roots are still checked).
func verifyDir(dir string, ring keyring, onEntry func(Entry)) (*state, error) {
	st, err := scanSegments(dir, onEntry)
	if err != nil {
		return nil, err
	}
	if st.checkpoints, err = readCheckpoints(dir); err != nil {
		return nil, err
	}
	next := uint64(1)
	for i, cp := range st.checkpoints {
		if cp.FirstSeq != next {
			return nil, invalidf("checkpoint %d starts at seq %d, expected %d", i+1, cp.FirstSeq, next)
		}
		if cp.LastSeq < cp.FirstSeq {
			return nil, invalidf("checkpoint %d has empty range %d..%d", i+1, cp.FirstSeq, cp.LastSeq)
		}
		if cp.LastSeq > st.count {
			return nil, invalidf("checkpoint %d covers seq %d but the ledger ends at %d (entries removed or truncated)", i+1, cp.LastSeq, st.count)
		}
		if root := merkleRoot(st.leaves[cp.FirstSeq-1 : cp.LastSeq]); root != cp.Root {
			return nil, invalidf("checkpoint %d: Merkle root does not match entries %d..%d", i+1, cp.FirstSeq, cp.LastSeq)
		}
		if ring != nil {
			if err := checkSignature(cp, ring); err != nil {
				return nil, invalidf("checkpoint %d: %v", i+1, err)
			}
		}
		next = cp.LastSeq + 1
	}
	return st, nil
}

func checkSignature(cp Checkpoint, ring keyring) error {
	pub, ok := ring[cp.KeyID]
	if !ok {
		return fmt.Errorf("signed by unknown key %q", cp.KeyID)
	}
	if !ed25519.Verify(pub, checkpointDigest(cp), cp.Signature) {
		return errors.New("bad signature")
	}
	return nil
}

type segmentFile struct {
	name  string
	first uint64
}

func listSegments(dir string) ([]segmentFile, error) {
	des, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var segs []segmentFile
	for _, de := range des {
		n := de.Name()
		if !strings.HasPrefix(n, segmentPrefix) || !strings.HasSuffix(n, segmentSuffix) {
			continue
		}
		first, err := strconv.ParseUint(strings.TrimSuffix(strings.TrimPrefix(n, segmentPrefix), segmentSuffix), 10, 64)
		if err != nil || segmentName(first) != n || !de.Type().IsRegular() {
			return nil, invalidf("unexpected segment file %q", n)
		}
		segs = append(segs, segmentFile{n, first})
	}
	sort.Slice(segs, func(i, j int) bool { return segs[i].first < segs[j].first })
	return segs, nil
}

// readLines streams newline-terminated lines; a final line without newline is
// a torn write and reported as invalid.
func readLines(path string, fn func(line []byte) error) (int, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	rd := bufio.NewReaderSize(f, 1<<16)
	n := 0
	for {
		line, err := rd.ReadBytes('\n')
		if err == io.EOF {
			if len(line) > 0 {
				return n, invalidf("%s: incomplete last line", filepath.Base(path))
			}
			return n, nil
		}
		if err != nil {
			return n, err
		}
		if err := fn(line[:len(line)-1]); err != nil {
			return n, err
		}
		n++
	}
}

// decodeStrict decodes one JSON line into v and requires the line to be
// byte-identical to what we would write, so the on-disk format is canonical.
func decodeStrict(line []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	again, err := json.Marshal(v)
	if err != nil || !bytes.Equal(again, line) {
		return errors.New("non-canonical encoding")
	}
	return nil
}

func scanSegments(dir string, onEntry func(Entry)) (*state, error) {
	segs, err := listSegments(dir)
	if err != nil {
		return nil, err
	}
	st := &state{}
	for i, seg := range segs {
		if seg.first != st.count+1 {
			return nil, invalidf("%s starts at seq %d, expected %d (segment missing or reordered)", seg.name, seg.first, st.count+1)
		}
		n, err := readLines(filepath.Join(dir, seg.name), func(line []byte) error {
			var w entryWire
			if err := decodeStrict(line, &w); err != nil {
				return invalidf("%s: entry after seq %d: %v", seg.name, st.count, err)
			}
			e := w.entry()
			switch {
			case e.Seq != st.count+1:
				return invalidf("%s: seq %d where %d expected (entry removed or reordered)", seg.name, e.Seq, st.count+1)
			case e.PrevHash != st.lastHash:
				return invalidf("seq %d: previous-hash link broken", e.Seq)
			case e.Hash != entryHash(e.Seq, e.PrevHash, e.Event):
				return invalidf("seq %d: entry hash does not match content (entry modified)", e.Seq)
			}
			st.count, st.lastHash = e.Seq, e.Hash
			st.leaves = append(st.leaves, e.Hash)
			if onEntry != nil {
				onEntry(e)
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
		if n == 0 && i != len(segs)-1 {
			return nil, invalidf("%s is empty but is not the last segment", seg.name)
		}
		st.lastSegment, st.lastSegN = seg.name, n
	}
	return st, nil
}

func readCheckpoints(dir string) ([]Checkpoint, error) {
	path := filepath.Join(dir, checkpointsFile)
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	var cps []Checkpoint
	_, err := readLines(path, func(line []byte) error {
		var w checkpointWire
		if err := decodeStrict(line, &w); err != nil {
			return invalidf("%s: checkpoint %d: %v", checkpointsFile, len(cps)+1, err)
		}
		cps = append(cps, w.checkpoint())
		return nil
	})
	return cps, err
}

// Prove builds an inclusion proof for entry seq from a ledger directory. The
// entry must be covered by a checkpoint. The ledger structure is verified
// first; signatures are the verifier's job (VerifyInclusion).
func Prove(dir string, seq uint64) (InclusionProof, error) {
	var target Entry
	st, err := verifyDir(dir, nil, func(e Entry) {
		if e.Seq == seq {
			target = e
		}
	})
	if err != nil {
		return InclusionProof{}, err
	}
	if seq == 0 || seq > st.count {
		return InclusionProof{}, fmt.Errorf("audit: no entry with seq %d", seq)
	}
	for _, cp := range st.checkpoints {
		if seq >= cp.FirstSeq && seq <= cp.LastSeq {
			batch := st.leaves[cp.FirstSeq-1 : cp.LastSeq]
			return InclusionProof{
				Entry:      target,
				Checkpoint: cp,
				Path:       merklePath(int(seq-cp.FirstSeq), batch),
			}, nil
		}
	}
	return InclusionProof{}, ErrNotCheckpointed
}

// VerifyInclusion checks, with no access to the ledger, that the proof's entry
// is intact, that it belongs to the checkpoint's Merkle tree, and that the
// checkpoint is signed by one of keys. Errors wrap ErrInvalid.
func VerifyInclusion(p InclusionProof, keys []ed25519.PublicKey) error {
	e, cp := p.Entry, p.Checkpoint
	if e.Hash != entryHash(e.Seq, e.PrevHash, e.Event) {
		return invalidf("entry hash does not match content")
	}
	if e.Seq < cp.FirstSeq || e.Seq > cp.LastSeq || cp.LastSeq < cp.FirstSeq {
		return invalidf("entry seq %d is outside checkpoint range %d..%d", e.Seq, cp.FirstSeq, cp.LastSeq)
	}
	if err := checkSignature(cp, newKeyring(keys)); err != nil {
		return invalidf("checkpoint: %v", err)
	}
	root, ok := rootFromPath(e.Seq-cp.FirstSeq, cp.LastSeq-cp.FirstSeq+1, e.Hash, p.Path)
	if !ok || root != cp.Root {
		return invalidf("audit path does not lead to the checkpoint root")
	}
	return nil
}
