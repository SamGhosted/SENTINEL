package audit

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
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
	// VerifyKeys, when set, makes Open also verify checkpoint signatures.
	// Without them Open still checks chain, hashes and Merkle roots.
	VerifyKeys []ed25519.PublicKey
}

// FileLedger is an append-only Ledger stored as JSON Lines segments
// (segment-<firstSeq>.jsonl) plus a separate checkpoints.jsonl.
//
// It exposes no update or delete. A torn or corrupted file makes
// OpenFileLedger fail rather than guess: recovery is a human decision.
type FileLedger struct {
	mu      sync.Mutex
	dir     string
	signer  Signer
	segSize int
	unlock  func()

	seg     *os.File
	segN    int
	seq     uint64
	prev    [32]byte
	pending [][32]byte // entry hashes not yet covered by a checkpoint
	nextCP  uint64     // first seq of the next checkpoint batch
	broken  error      // set when the on-disk state can no longer be trusted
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
	var ring keyring
	if len(opts.VerifyKeys) > 0 {
		ring = newKeyring(opts.VerifyKeys)
	}
	st, err := verifyDir(dir, ring, nil)
	if err != nil {
		unlock()
		return nil, fmt.Errorf("audit: refusing to open ledger: %w", err)
	}
	l := &FileLedger{
		dir: dir, signer: opts.Signer, segSize: opts.SegmentSize, unlock: unlock,
		segN: st.lastSegN, seq: st.count, prev: st.lastHash, nextCP: 1,
	}
	if l.segSize <= 0 {
		l.segSize = DefaultSegmentSize
	}
	if n := len(st.checkpoints); n > 0 {
		l.nextCP = st.checkpoints[n-1].LastSeq + 1
	}
	l.pending = append(l.pending, st.leaves[l.nextCP-1:]...)
	if st.lastSegment != "" {
		f, err := os.OpenFile(filepath.Join(dir, st.lastSegment), os.O_WRONLY|os.O_APPEND, 0)
		if err != nil {
			unlock()
			return nil, err
		}
		l.seg = f
	}
	return l, nil
}

func validateEvent(e Event) error {
	if y := e.Time.Year(); y < 0 || y > 9999 {
		return errors.New("audit: event time out of range")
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

func syncDir(dir string) error {
	d, err := os.Open(dir)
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
	if err := validateEvent(e); err != nil {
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
	f, err := os.OpenFile(filepath.Join(l.dir, segmentName(first)), os.O_WRONLY|os.O_APPEND|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("audit: new segment: %w", err)
	}
	if err := syncDir(l.dir); err != nil {
		f.Close()
		return fmt.Errorf("audit: sync directory: %w", err)
	}
	if l.seg != nil {
		l.seg.Close() // already fsynced after each append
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
	line, err := json.Marshal(cp.wire())
	if err != nil {
		return Checkpoint{}, err
	}

	path := filepath.Join(l.dir, checkpointsFile)
	_, statErr := os.Stat(path)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return Checkpoint{}, fmt.Errorf("audit: checkpoint file: %w", err)
	}
	defer f.Close()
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
