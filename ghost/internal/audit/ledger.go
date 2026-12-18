// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package audit

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/SamGhosted/SENTINEL/ghost/internal/pqsig"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	lockFile = "LOCK"
	// DefaultSegmentSize is the number of entries per segment file.
	DefaultSegmentSize = 10000
)

// Options configures OpenFileLedger.
type Options struct {
	// Signer signs checkpoints. Without one, Checkpoint returns an error.
	Signer Signer
	// SegmentSize is the maximum entries per segment file (default 10000).
	SegmentSize int
	// VerifyKeys are the keys whose checkpoint signatures Open accepts, e.g.
	// the keys used before a rotation. The Signer's own key is added when the
	// Signer exposes it (Public() ed25519.PublicKey).
	//
	// With a Signer, Open requires at least one key and refuses a Signer whose
	// key is not among them: otherwise a ledger whose checkpoints were forged
	// with another key would be reopened, and the real key would then endorse
	// the forged history through the hash chain. Without a Signer and without
	// keys, Open checks chain, hashes and Merkle roots but not signatures.
	VerifyKeys []ed25519.PublicKey
	// HybridVerifyKeys are post-quantum hybrid keys (Ed25519 + ML-DSA-65)
	// whose checkpoints Open accepts; a HybridSigner's own key is added.
	HybridVerifyKeys []*pqsig.PublicKey
}

// publicKeyer is implemented by signers that can reveal their public key.
type publicKeyer interface{ Public() ed25519.PublicKey }

// FileLedger is an append-only Ledger stored as JSON Lines segments
// (segment-<firstSeq>.jsonl) plus a separate checkpoints.jsonl.
//
// It exposes no update or delete. A torn or corrupted file makes
// OpenFileLedger fail rather than guess: recovery is a human decision.
type FileLedger struct {
	mu      sync.Mutex
	dir     string
	signer  Signer
	ring    keyring // verification keys; non-nil whenever signer is set
	segSize int
	unlock  func()

	seg     *os.File
	segN    int
	seq     uint64
	prev    [32]byte
	pending [][32]byte // entry hashes not yet covered by a checkpoint
	nextCP  uint64     // first seq of the next checkpoint batch
	broken  error      // set when the on-disk state can no longer be trusted
	hybrid  bool       // a hybrid checkpoint exists: classical-only is refused
	closed  bool
}

var _ Ledger = (*FileLedger)(nil)

// OpenFileLedger opens or creates a ledger in dir, re-verifying the whole
// chain. It refuses to open a corrupted ledger.
func OpenFileLedger(dir string, opts Options) (*FileLedger, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	unlock, err := lockDir(dir)
	if err != nil {
		return nil, err
	}
	ring, err := openKeyring(opts)
	if err != nil {
		unlock()
		return nil, err
	}
	st, err := verifyDir(dir, ring, nil)
	if err != nil {
		unlock()
		return nil, fmt.Errorf("audit: refusing to open ledger: %w", err)
	}
	l := &FileLedger{
		dir: dir, signer: opts.Signer, ring: ring, segSize: opts.SegmentSize, unlock: unlock,
		segN: st.lastSegN, seq: st.count, prev: st.lastHash, nextCP: 1,
	}
	if l.segSize <= 0 {
		l.segSize = DefaultSegmentSize
	}
	if n := len(st.checkpoints); n > 0 {
		l.nextCP = st.checkpoints[n-1].LastSeq + 1
		l.hybrid = isHybrid(st.checkpoints[n-1].KeyID)
	}
	l.pending = append(l.pending, st.leaves[l.nextCP-1:]...)
	if st.lastSegment != "" {
		f, err := os.OpenFile(filepath.Join(dir, st.lastSegment), os.O_WRONLY|os.O_APPEND|noFollow, 0) // #nosec G304 -- validated segment name
		if err != nil {
			unlock()
			return nil, err
		}
		l.seg = f
	}
	return l, nil
}

func openKeyring(opts Options) (keyring, error) {
	keys := append([]ed25519.PublicKey(nil), opts.VerifyKeys...)
	hy := append([]*pqsig.PublicKey(nil), opts.HybridVerifyKeys...)
	if pk, ok := opts.Signer.(publicKeyer); ok {
		keys = append(keys, pk.Public())
	}
	if pk, ok := opts.Signer.(*HybridSigner); ok {
		hy = append(hy, pk.Public())
	}
	if len(keys)+len(hy) == 0 {
		if opts.Signer != nil {
			return nil, errors.New("audit: a Signer requires VerifyKeys (its public key at least)")
		}
		return nil, nil
	}
	ring, err := newKeyring(keys, hy...)
	if err != nil {
		return nil, err
	}
	if opts.Signer != nil {
		if _, ok := ring[opts.Signer.KeyID()]; !ok {
			return nil, fmt.Errorf("audit: signer key %q is not among the verification keys", opts.Signer.KeyID())
		}
	}
	return ring, nil
}

// checkStoredEvent checks what the JSON encoding cannot represent or could
// represent in several ways: years outside 0..9999, a non-UTC offset (same
// instant, different bytes) and invalid UTF-8.
func checkStoredEvent(e Event) error {
	if y := e.Time.Year(); y < 0 || y > 9999 {
		return errors.New("audit: event time out of range")
	}
	if _, off := e.Time.Zone(); off != 0 {
		return errors.New("audit: event time is not UTC")
	}
	ok := utf8.ValidString(e.Actor) && utf8.ValidString(e.Kind) &&
		utf8.ValidString(e.MandateID) && utf8.ValidString(e.RequestID)
	for k, v := range e.Data {
		ok = ok && utf8.ValidString(k) && utf8.ValidString(v)
	}
	if !ok {
		return errors.New("audit: event contains invalid UTF-8")
	}
	return nil
}

// appendDurable writes line and fsyncs. A failed write is rolled back so no
// partial line stays on disk; a failed fsync, or a failed rollback, leaves the
// file in an unknown state and is reported as fatal.
func appendDurable(f *os.File, line []byte) (fatal bool, err error) {
	fi, err := f.Stat()
	if err != nil {
		return false, err
	}
	if _, err := f.Write(line); err != nil {
		if terr := f.Truncate(fi.Size()); terr != nil {
			return true, fmt.Errorf("%w (rollback failed: %v)", err, terr)
		}
		return false, err
	}
	if err := f.Sync(); err != nil {
		return true, err
	}
	return false, nil
}

// syncDir is a variable so tests can simulate a failing directory fsync.
var syncDir = syncDirectory

func syncDirectory(dir string) error {
	d, err := os.Open(dir) // #nosec G304 -- the ledger directory itself
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// Append chains e into the ledger and returns only after the entry is on
// stable storage. Any error means the event was NOT recorded and the caller
// must not proceed with the audited action (fail closed).
func (l *FileLedger) Append(ctx context.Context, e Event) (Entry, error) {
	if err := ctx.Err(); err != nil {
		return Entry{}, err
	}
	if e.Time.IsZero() {
		e.Time = time.Now()
	}
	e.Time = e.Time.UTC()
	if e.Actor == "" || e.Kind == "" {
		return Entry{}, errors.New("audit: event needs an actor and a kind (§6.1)")
	}
	if err := checkStoredEvent(e); err != nil {
		return Entry{}, err
	}
	if e.Data != nil { // do not alias the caller's map
		d := make(map[string]string, len(e.Data))
		for k, v := range e.Data {
			d[k] = v
		}
		e.Data = d
	}

	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.usable(); err != nil {
		return Entry{}, err
	}
	if l.seg == nil || l.segN >= l.segSize {
		if err := l.rotate(l.seq + 1); err != nil {
			return Entry{}, err
		}
	}
	ent := Entry{Seq: l.seq + 1, PrevHash: l.prev, Event: e}
	ent.Hash = entryHash(ent.Seq, ent.PrevHash, ent.Event)
	line, err := json.Marshal(ent.wire())
	if err != nil {
		return Entry{}, err
	}
	if len(line)+1 > MaxLineSize {
		return Entry{}, fmt.Errorf("audit: event too large (%d bytes encoded, max %d)", len(line)+1, MaxLineSize)
	}
	if fatal, err := appendDurable(l.seg, append(line, '\n')); err != nil {
		if fatal {
			l.broken = fmt.Errorf("audit: ledger disabled after unrecoverable write error: %w", err)
		}
		return Entry{}, fmt.Errorf("audit: append: %w", err)
	}
	l.seq, l.prev, l.segN = ent.Seq, ent.Hash, l.segN+1
	l.pending = append(l.pending, ent.Hash)
	return ent, nil
}

func (l *FileLedger) usable() error {
	if l.closed {
		return errors.New("audit: ledger is closed")
	}
	return l.broken
}

func (l *FileLedger) rotate(first uint64) error {
	f, err := os.OpenFile(filepath.Join(l.dir, segmentName(first)), os.O_WRONLY|os.O_APPEND|os.O_CREATE|os.O_EXCL|noFollow, 0o600)
	if err != nil {
		return fmt.Errorf("audit: new segment: %w", err)
	}
	if err := syncDir(l.dir); err != nil {
		// The new segment exists but may not survive a crash, and O_EXCL
		// would refuse to recreate it: stop here instead of failing on every
		// later call with a misleading "file exists".
		_ = f.Close()
		l.broken = fmt.Errorf("audit: ledger disabled: new segment %s not durable: %w", segmentName(first), err)
		return l.broken
	}
	if l.seg != nil {
		_ = l.seg.Close() // already fsynced after each append
	}
	l.seg, l.segN = f, 0
	return nil
}

// ErrNoSigner is returned by Checkpoint when the ledger has no Signer.
var ErrNoSigner = errors.New("audit: no signer configured")

// ErrNothingToCheckpoint is returned when no entry was added since the last
// checkpoint.
var ErrNothingToCheckpoint = errors.New("audit: no new entries since last checkpoint")

// Checkpoint signs the Merkle root of the entries added since the previous
// checkpoint and stores it in checkpoints.jsonl. Anchoring the result outside
// GHOST (§6.2) is the caller's job.
func (l *FileLedger) Checkpoint(ctx context.Context) (Checkpoint, error) {
	if err := ctx.Err(); err != nil {
		return Checkpoint{}, err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.usable(); err != nil {
		return Checkpoint{}, err
	}
	if l.signer == nil {
		return Checkpoint{}, ErrNoSigner
	}
	if len(l.pending) == 0 {
		return Checkpoint{}, ErrNothingToCheckpoint
	}
	if l.hybrid && !isHybrid(l.signer.KeyID()) {
		return Checkpoint{}, errors.New("audit: ledger is signed post-quantum; a classical-only checkpoint would be a downgrade")
	}
	cp := Checkpoint{
		FirstSeq: l.nextCP,
		LastSeq:  l.seq,
		Root:     merkleRoot(l.pending),
		KeyID:    l.signer.KeyID(),
	}
	sig, err := l.signer.Sign(checkpointDigest(cp))
	if err != nil {
		return Checkpoint{}, fmt.Errorf("audit: sign checkpoint: %w", err)
	}
	cp.Signature = sig
	// A faulty signer (HSM glitch, wrong key) must not write a checkpoint
	// that would make the whole ledger unverifiable.
	if err := checkSignature(cp, l.ring); err != nil {
		return Checkpoint{}, fmt.Errorf("audit: signer produced an unverifiable checkpoint: %w", err)
	}
	line, err := json.Marshal(cp.wire())
	if err != nil {
		return Checkpoint{}, err
	}

	path := filepath.Join(l.dir, checkpointsFile)
	_, statErr := os.Stat(path)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE|noFollow, 0o600) // #nosec G304 -- fixed name
	if err != nil {
		return Checkpoint{}, fmt.Errorf("audit: checkpoint file: %w", err)
	}
	defer func() { _ = f.Close() }() // fsynced by appendDurable
	if fatal, err := appendDurable(f, append(line, '\n')); err != nil {
		if fatal {
			l.broken = fmt.Errorf("audit: ledger disabled after unrecoverable checkpoint write error: %w", err)
		}
		return Checkpoint{}, fmt.Errorf("audit: write checkpoint: %w", err)
	}
	if errors.Is(statErr, os.ErrNotExist) {
		if err := syncDir(l.dir); err != nil {
			l.broken = fmt.Errorf("audit: sync directory: %w", err)
			return Checkpoint{}, l.broken
		}
	}
	l.nextCP, l.pending = l.seq+1, nil
	return cp, nil
}

// Close releases the ledger. Further calls to Append or Checkpoint fail.
func (l *FileLedger) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return nil
	}
	l.closed = true
	var err error
	if l.seg != nil {
		err = l.seg.Close()
	}
	l.unlock()
	return err
}

var _ io.Closer = (*FileLedger)(nil)
