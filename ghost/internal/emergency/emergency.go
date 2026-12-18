// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package emergency is the local emergency journal of GHOST (§5.2 of the
// November 2026 report, study of D20).
//
// The audit ledger is the record of everything GHOST does, and every action
// is journaled before it runs (fail closed). Stopping is the one exception:
// a kill switch or an emergency stop of the responses only refuses, so it
// takes effect even when the ledger cannot record it. Until now such a stop
// was kept in memory only, and a restart lost its trace.
//
// The emergency journal keeps those records: an append-only file, separate
// from the ledger (ideally on another disk), each record hash-chained to the
// previous one and signed with the instance key. It never authorizes
// anything: only records of stops are written to it. When the ledger works
// again, Reconcile copies every pending record into the ledger (kind
// emergency.reconciled, with the original kind, time and record hash), then
// writes a local marker; nothing is ever removed. A journal whose chain or
// signatures do not verify is refused, for reading and for writing, and
// reported: the stops it may hold are then for a human to establish.
//
// Reconciliation is at least once: a crash between the ledger entry and the
// local marker copies the record again at the next reconciliation, with the
// same record hash, which identifies the duplicate.
package emergency

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/SamGhosted/SENTINEL/ghost/internal/pqsig"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
)

// FileName is the journal file inside its directory.
const FileName = "emergency.jsonl"

// KindReconciled is the ledger kind of a reconciled record.
const KindReconciled = "emergency.reconciled"

// Bounds: the journal holds rare events; a full journal refuses new records
// (the stop itself still applies).
const (
	MaxRecords = 10_000
	MaxLine    = 16 << 10
)

// ErrInvalid reports a journal that does not verify.
var ErrInvalid = errors.New("emergency: journal does not verify")

// Record is one line of the journal.
type Record struct {
	Seq       uint64            `json:"seq"`
	Time      time.Time         `json:"time"`
	Actor     string            `json:"actor,omitempty"`
	Kind      string            `json:"kind,omitempty"`
	MandateID string            `json:"mandate,omitempty"`
	RequestID string            `json:"request,omitempty"`
	Data      map[string]string `json:"data,omitempty"`
	// Reconciled, on a marker, is the last record copied into the ledger.
	Reconciled uint64 `json:"reconciled,omitempty"`
	Prev       string `json:"prev"`
	Hash       string `json:"hash"`
	KeyID      string `json:"key_id"`
	Sig        string `json:"sig"`
}

// digest is the SHA-256 of the record without Hash, KeyID and Sig, with
// domain separation. encoding/json sorts map keys: the encoding is
// deterministic.
func (r Record) digest() ([]byte, error) {
	r.Hash, r.KeyID, r.Sig = "", "", ""
	b, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	h := sha256.New()
	h.Write([]byte("ghost.emergency.v1\n"))
	h.Write(b)
	return h.Sum(nil), nil
}

// Journal is an open emergency journal. It is safe for concurrent use.
type Journal struct {
	mu      sync.Mutex
	path    string
	signer  audit.Signer
	records []Record
	last    uint64 // last reconciled record
	broken  error
}

// Context is the hybrid signing context of emergency records.
const Context = "ghost.emergency.v1"

// Open opens or creates the journal in dir and verifies it against pubs
// (the instance's public keys). A journal that does not verify is returned
// broken: Verify reports why, Record and Reconcile refuse.
func Open(dir string, signer audit.Signer, pubs []ed25519.PublicKey) (*Journal, error) {
	if signer == nil {
		return nil, errors.New("emergency: a signer is required")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	j := &Journal{path: filepath.Join(dir, FileName), signer: signer}
	recs, err := read(j.path, pubs)
	if err != nil && !errors.Is(err, ErrInvalid) {
		return nil, err
	}
	j.broken = err
	j.records = recs
	for _, r := range recs {
		if r.Reconciled > j.last {
			j.last = r.Reconciled
		}
	}
	return j, nil
}

// read loads and verifies the journal.
func read(path string, pubs []ed25519.PublicKey) ([]Record, error) {
	f, err := os.Open(path) // #nosec G304 -- path inside the instance's data directory
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	keys := map[string]ed25519.PublicKey{}
	for _, p := range pubs {
		keys[audit.KeyIDOfAny(p)] = p
	}
	var out []Record
	prev := ""
	hybrid := false
	sc := bufio.NewScanner(io.LimitReader(f, int64(MaxRecords+1)*MaxLine))
	sc.Buffer(make([]byte, 0, 4096), MaxLine)
	for sc.Scan() {
		var r Record
		dec := json.NewDecoder(bytes.NewReader(sc.Bytes()))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&r); err != nil {
			return out, fmt.Errorf("%w: line %d: %v", ErrInvalid, len(out)+1, err)
		}
		if r.Seq != uint64(len(out))+1 || r.Prev != prev {
			return out, fmt.Errorf("%w: record %d: broken chain", ErrInvalid, len(out)+1)
		}
		d, err := r.digest()
		if err != nil || hex.EncodeToString(d) != r.Hash {
			return out, fmt.Errorf("%w: record %d: hash", ErrInvalid, r.Seq)
		}
		sig, err := hex.DecodeString(r.Sig)
		pub, ok := keys[r.KeyID]
		if err != nil || !ok || !pqsig.VerifyAnyAt(pub, Context, d, sig, r.Time) {
			return out, fmt.Errorf("%w: record %d: signature", ErrInvalid, r.Seq)
		}
		// No downgrade: once a record is signed with a hybrid key, a later
		// classical-only record is refused.
		if len(pub) == pqsig.PublicKeySize {
			hybrid = true
		} else if hybrid {
			return out, fmt.Errorf("%w: record %d: classical signature after a hybrid one", ErrInvalid, r.Seq)
		}
		if r.Reconciled > r.Seq {
			return out, fmt.Errorf("%w: record %d: marker ahead of the journal", ErrInvalid, r.Seq)
		}
		out = append(out, r)
		prev = r.Hash
	}
	if err := sc.Err(); err != nil {
		return out, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	return out, nil
}

// Verify reports whether the journal verified when it was opened.
func (j *Journal) Verify() error {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.broken
}

// append signs and writes r (Seq, Prev set here) with one fsync. Needs mu.
func (j *Journal) append(r Record) (Record, error) {
	if j.broken != nil {
		return Record{}, fmt.Errorf("emergency: journal refused: %w", j.broken)
	}
	if len(j.records) >= MaxRecords {
		return Record{}, errors.New("emergency: journal full")
	}
	r.Seq = uint64(len(j.records)) + 1
	if n := len(j.records); n > 0 {
		r.Prev = j.records[n-1].Hash
	}
	r.Time = r.Time.UTC()
	d, err := r.digest()
	if err != nil {
		return Record{}, err
	}
	sig, err := j.signer.Sign(d)
	if err != nil {
		return Record{}, fmt.Errorf("emergency: signing: %w", err)
	}
	r.Hash, r.KeyID, r.Sig = hex.EncodeToString(d), j.signer.KeyID(), hex.EncodeToString(sig)
	line, err := json.Marshal(r)
	if err != nil {
		return Record{}, err
	}
	if len(line)+1 > MaxLine {
		return Record{}, errors.New("emergency: record too large")
	}
	f, err := os.OpenFile(j.path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600) // #nosec G304 -- see read
	if err != nil {
		return Record{}, err
	}
	_, werr := f.Write(append(line, '\n'))
	serr := f.Sync()
	cerr := f.Close()
	if err := errors.Join(werr, serr, cerr); err != nil {
		// The disk state is unknown: no further write (like the ledger).
		j.broken = fmt.Errorf("%w: last write failed: %v", ErrInvalid, err)
		return Record{}, err
	}
	j.records = append(j.records, r)
	return r, nil
}

// Record keeps ev, which the ledger could not record. Only stops belong
// here: the caller writes nothing that would authorize an action.
func (j *Journal) Record(_ context.Context, ev audit.Event) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if ev.Kind == "" {
		return errors.New("emergency: a record needs a kind")
	}
	if ev.Time.IsZero() {
		ev.Time = time.Now()
	}
	data := make(map[string]string, len(ev.Data))
	for k, v := range ev.Data {
		data[k] = v
	}
	_, err := j.append(Record{Time: ev.Time, Actor: ev.Actor, Kind: ev.Kind, MandateID: ev.MandateID, RequestID: ev.RequestID, Data: data})
	return err
}

// Pending returns the records not yet copied into the ledger, in order.
func (j *Journal) Pending() []Record {
	j.mu.Lock()
	defer j.mu.Unlock()
	var out []Record
	for _, r := range j.records {
		if r.Kind != "" && r.Seq > j.last {
			out = append(out, r)
		}
	}
	return out
}

// PendingCount is the number of records not yet copied into the ledger.
func (j *Journal) PendingCount() int { return len(j.Pending()) }

// AppendFunc writes one event to the audit ledger.
type AppendFunc func(context.Context, audit.Event) error

// Reconcile copies the pending records into the ledger, in order, each
// followed by a local marker. It stops at the first ledger failure (the
// rest stays pending). It returns the records copied.
func (j *Journal) Reconcile(ctx context.Context, ledger AppendFunc, now time.Time) ([]Record, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.broken != nil {
		return nil, fmt.Errorf("emergency: reconciliation refused: %w", j.broken)
	}
	var done []Record
	for _, r := range append([]Record(nil), j.records...) {
		if r.Kind == "" || r.Seq <= j.last {
			continue
		}
		data := map[string]string{
			"emergency_kind": r.Kind, "emergency_time": r.Time.Format(time.RFC3339Nano),
			"emergency_seq": strconv.FormatUint(r.Seq, 10), "emergency_hash": r.Hash,
		}
		for k, v := range r.Data {
			if _, clash := data[k]; !clash {
				data[k] = v
			}
		}
		if err := ledger(ctx, audit.Event{Time: now.UTC(), Actor: r.Actor, Kind: KindReconciled,
			MandateID: r.MandateID, RequestID: r.RequestID, Data: data}); err != nil {
			return done, fmt.Errorf("emergency: ledger refused record %d: %w", r.Seq, err)
		}
		if _, err := j.append(Record{Time: now, Reconciled: r.Seq}); err != nil {
			return done, err
		}
		j.last = r.Seq
		done = append(done, r)
	}
	return done, nil
}
