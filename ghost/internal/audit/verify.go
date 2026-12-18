// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package audit

import (
	"bufio"
	"crypto/ed25519"
	"errors"
	"fmt"
	"github.com/SamGhosted/SENTINEL/ghost/internal/pqsig"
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
	// Anchors is the number of externally kept checkpoints found identical
	// in the ledger (VerifyAnchored).
	Anchors int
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

// verifier checks one checkpoint signature over its digest.
type verifier func(digest, sig []byte) bool

type keyring map[string]verifier

func newKeyring(keys []ed25519.PublicKey, hybrid ...*pqsig.PublicKey) (keyring, error) {
	r := keyring{}
	for _, k := range keys {
		if len(k) == pqsig.PublicKeySize { // hybrid key (ParseLedgerKeysPEM)
			h, err := pqsig.NewPublicKey(k)
			if err != nil {
				return nil, err
			}
			hybrid = append(hybrid, h)
			continue
		}
		// ed25519.Verify panics on a key of the wrong length.
		if len(k) != ed25519.PublicKeySize {
			return nil, errors.New("audit: invalid ed25519 public key")
		}
		k := k
		r[KeyIDOf(k)] = func(d, sig []byte) bool { return ed25519.Verify(k, d, sig) }
	}
	for _, h := range hybrid {
		if h == nil {
			return nil, errors.New("audit: nil hybrid public key")
		}
		h := h
		r[h.KeyID()] = func(d, sig []byte) bool { return h.Verify(HybridContext, d, sig) == nil }
	}
	return r, nil
}

// isHybrid reports whether a checkpoint key id is post-quantum hybrid.
func isHybrid(keyID string) bool { return strings.HasPrefix(keyID, pqsig.Algorithm+":") }

// Verify independently checks a ledger directory: hash chain, entry hashes,
// sequence continuity, Merkle roots and checkpoint signatures against the
// given public keys. It trusts nothing in the directory. An error wrapping
// ErrInvalid means the ledger is not trustworthy; any other error is an I/O
// problem and says nothing about validity.
func Verify(dir string, keys []ed25519.PublicKey) (Report, error) {
	return VerifyAnchored(dir, keys, nil)
}

// VerifyAnchored is Verify plus a comparison with checkpoints kept outside
// GHOST (§6.2: client copy, RFC 3161 timestamp, transparency log). Each
// anchor must carry a valid signature and appear in the ledger with the same
// range, root and key. This is what detects an operator who truncates or
// rewrites the ledger and drops the checkpoints that would betray it.
func VerifyAnchored(dir string, keys []ed25519.PublicKey, anchors []Checkpoint) (Report, error) {
	r, _, err := verifyAnchored(dir, keys, anchors)
	return r, err
}

// VerifyHybrid is VerifyAnchored accepting post-quantum hybrid keys
// (Ed25519 + ML-DSA-65) next to classical ones: a ledger signed with
// Ed25519 before its migration stays verifiable.
func VerifyHybrid(dir string, keys []ed25519.PublicKey, hybrid []*pqsig.PublicKey, anchors []Checkpoint) (Report, error) {
	r, _, err := verifyAnchored(dir, keys, anchors, hybrid...)
	return r, err
}

func verifyAnchored(dir string, keys []ed25519.PublicKey, anchors []Checkpoint, hybrid ...*pqsig.PublicKey) (Report, *state, error) {
	if len(keys)+len(hybrid) == 0 {
		return Report{}, nil, errors.New("audit: at least one public key is required")
	}
	ring, err := newKeyring(keys, hybrid...)
	if err != nil {
		return Report{}, nil, err
	}
	st, err := verifyDir(dir, ring, nil)
	if err != nil {
		return Report{}, nil, err
	}
	for i, a := range anchors {
		if err := checkSignature(a, ring); err != nil {
			return Report{}, nil, invalidf("anchor %d: %v", i+1, err)
		}
		if !hasCheckpoint(st.checkpoints, a) {
			return Report{}, nil, invalidf("anchor %d (seq %d..%d) is not in the ledger (history truncated or rewritten)", i+1, a.FirstSeq, a.LastSeq)
		}
	}
	r := Report{Entries: st.count, Checkpoints: len(st.checkpoints), Anchors: len(anchors)}
	if n := len(st.checkpoints); n > 0 {
		r.CheckpointedThrough = st.checkpoints[n-1].LastSeq
	}
	r.UnanchoredEntries = st.count - r.CheckpointedThrough
	return r, st, nil
}

// errStopRead ends the second pass of ReadVerified at the verified length.
var errStopRead = errors.New("stop")

// ReadVerified gives read access to the events (§6.3). It first verifies dir
// like VerifyAnchored, then calls fn for each entry in order. The second pass
// matches every entry against the hashes the verification established and
// stops at the verified length, so fn never sees content that was not
// verified, even if the directory changes in between (a concurrent writer,
// or tampering after the first pass). An error from fn stops the read and
// is returned as is.
//
// Entries after Report.CheckpointedThrough are chain-checked but covered by
// no signature yet; callers may want to label them as such.
func ReadVerified(dir string, keys []ed25519.PublicKey, anchors []Checkpoint, fn func(Entry) error) (Report, error) {
	r, st, err := verifyAnchored(dir, keys, anchors)
	if err != nil {
		return Report{}, err
	}
	if st.count == 0 {
		return r, nil
	}
	var fnErr error
	_, err = scanSegments(dir, func(e Entry) error {
		if e.Hash != st.leaves[e.Seq-1] {
			return invalidf("seq %d changed after verification", e.Seq)
		}
		if fnErr = fn(e); fnErr != nil {
			return fnErr
		}
		if e.Seq == st.count {
			return errStopRead
		}
		return nil
	})
	switch {
	case fnErr != nil:
		return Report{}, fnErr
	case errors.Is(err, errStopRead):
		return r, nil
	case err == nil:
		// The scan ended before the verified length: entries vanished.
		return Report{}, invalidf("ledger shrank after verification")
	default:
		return Report{}, err
	}
}

// hasCheckpoint compares what the signature binds; the signature bytes
// themselves may legitimately differ for a non-deterministic signer.
func hasCheckpoint(cps []Checkpoint, a Checkpoint) bool {
	for _, c := range cps {
		if c.FirstSeq == a.FirstSeq && c.LastSeq == a.LastSeq && c.Root == a.Root && c.KeyID == a.KeyID {
			return true
		}
	}
	return false
}

// verifyDir scans dir. ring may be nil to skip signature checks (used when
// reopening a ledger without keys; structure and roots are still checked).
//
// Checkpoints are read before segments: the writer appends an entry before
// any checkpoint covering it, so a scan concurrent with a live writer never
// sees a checkpoint beyond the entries it reads.
func verifyDir(dir string, ring keyring, onEntry func(Entry) error) (*state, error) {
	cps, err := readCheckpoints(dir)
	if err != nil {
		return nil, err
	}
	st, err := scanSegments(dir, onEntry)
	if err != nil {
		return nil, err
	}
	st.checkpoints = cps
	next := uint64(1)
	hybridSeen := false
	for i, cp := range st.checkpoints {
		// No downgrade: once the ledger is signed post-quantum, a later
		// classical-only checkpoint is refused (P9).
		if isHybrid(cp.KeyID) {
			hybridSeen = true
		} else if hybridSeen {
			return nil, invalidf("checkpoint %d is classical-only after a hybrid one (downgrade)", i+1)
		}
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
	verify, ok := ring[cp.KeyID]
	if !ok {
		return fmt.Errorf("signed by unknown key %q", cp.KeyID)
	}
	if !verify(checkpointDigest(cp), cp.Signature) {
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
// a torn write and reported as invalid, as is a line over MaxLineSize or a
// file that is not a regular file (symbolic links are not followed).
func readLines(path string, fn func(line []byte) error) (int, error) {
	if fi, err := os.Lstat(path); err != nil {
		return 0, err
	} else if !fi.Mode().IsRegular() {
		return 0, invalidf("%s is not a regular file", filepath.Base(path))
	}
	f, err := os.OpenFile(path, os.O_RDONLY|noFollow, 0) // #nosec G304 -- fixed names in the ledger dir
	if err != nil {
		return 0, err
	}
	defer func() { _ = f.Close() }()
	if fi, err := f.Stat(); err != nil {
		return 0, err
	} else if !fi.Mode().IsRegular() {
		return 0, invalidf("%s is not a regular file", filepath.Base(path))
	}
	rd := bufio.NewReaderSize(f, MaxLineSize)
	n := 0
	for {
		line, err := rd.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) {
			return n, invalidf("%s: line %d longer than %d bytes", filepath.Base(path), n+1, MaxLineSize)
		}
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

func scanSegments(dir string, onEntry func(Entry) error) (*state, error) {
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
			if err := checkStoredEvent(e.Event); err != nil {
				return invalidf("%s: seq %d: %v", seg.name, e.Seq, err)
			}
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
				return onEntry(e)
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
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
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
	st, err := verifyDir(dir, nil, func(e Entry) error {
		if e.Seq == seq {
			target = e
		}
		return nil
	})
	if err != nil {
		return InclusionProof{}, err
	}
	return proveFromState(st, target, seq)
}

// proveFromState builds the proof of target (entry seq) from an already
// scanned ledger.
func proveFromState(st *state, target Entry, seq uint64) (InclusionProof, error) {
	if seq == 0 || seq > st.count {
		return InclusionProof{}, fmt.Errorf("audit: no entry with seq %d", seq)
	}
	for _, cp := range st.checkpoints {
		if seq >= cp.FirstSeq && seq <= cp.LastSeq {
			// verifyDir bounds cp.LastSeq by the number of entries in memory,
			// so these conversions cannot overflow int.
			batch := st.leaves[cp.FirstSeq-1 : cp.LastSeq]
			return InclusionProof{
				Entry:      target,
				Checkpoint: cp,
				Path:       merklePath(int(seq-cp.FirstSeq), batch), // #nosec G115 -- < len(batch)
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
	ring, err := newKeyring(keys)
	if err != nil {
		return err
	}
	if err := checkStoredEvent(e.Event); err != nil {
		return invalidf("entry: %v", err)
	}
	if err := checkSignature(cp, ring); err != nil {
		return invalidf("checkpoint: %v", err)
	}
	root, ok := rootFromPath(e.Seq-cp.FirstSeq, cp.LastSeq-cp.FirstSeq+1, e.Hash, p.Path)
	if !ok || root != cp.Root {
		return invalidf("audit path does not lead to the checkpoint root")
	}
	return nil
}
