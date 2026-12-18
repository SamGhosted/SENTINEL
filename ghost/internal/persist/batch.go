// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package persist

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
)

// AppendBatch writes several entries with one write and one fsync: either
// all of them are recorded or, on error, none is (the file is cut back to
// its last acknowledged entry and the journal accepts no further append,
// as with Append). An empty batch does nothing.
func (j *Journal) AppendBatch(datas [][]byte) error {
	if len(datas) == 0 {
		return nil
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.closed {
		return errors.New("persist: journal is closed")
	}
	if j.broken != nil {
		return fmt.Errorf("persist: journal unusable after an earlier failure: %w", j.broken)
	}
	n, head := j.n, j.head
	var buf bytes.Buffer
	for _, data := range datas {
		if !json.Valid(data) {
			return errors.New("persist: payload is not valid JSON")
		}
		canon, err := json.Marshal(json.RawMessage(data))
		if err != nil {
			return err
		}
		n++
		h := chain(head, n, canon)
		b, err := json.Marshal(line{N: n, Prev: hex.EncodeToString(head[:]), Data: canon, Hash: hex.EncodeToString(h[:])})
		if err != nil {
			return err
		}
		var back line
		if err := json.Unmarshal(b, &back); err != nil || !bytes.Equal(back.Data, canon) {
			return errors.New("persist: entry does not round-trip")
		}
		if len(b)+1 > MaxLine {
			return errors.New("persist: entry too large")
		}
		buf.Write(b)
		buf.WriteByte('\n')
		head = h
	}
	if _, err := j.f.Write(buf.Bytes()); err != nil {
		return j.fail(err)
	}
	if err := j.sync(); err != nil {
		return j.fail(err)
	}
	j.n, j.head, j.size = n, head, j.size+int64(buf.Len())
	return nil
}

// Head returns the number of entries and the hash of the last one (the
// seed when the journal is empty). Anchoring it outside the file (in the
// audit ledger, for instance) makes the removal of the last entries
// detectable.
func (j *Journal) Head() (uint64, [32]byte) {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.n, j.head
}

// Size is the length of the verified file, in bytes.
func (j *Journal) Size() int64 {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.size
}

// ReadVerified reads and re-verifies a journal file without opening it for
// writing nor locking it: it is meant for files no process writes any more
// (a sealed segment). It returns the payloads, the number of entries and the
// head hash; any defect is an error.
func ReadVerified(path, label string) ([][]byte, uint64, [32]byte, error) {
	if err := checkMode(path, false); err != nil {
		return nil, 0, [32]byte{}, err
	}
	f, err := os.OpenFile(path, os.O_RDONLY|noFollow, 0) // #nosec G304 -- state directory
	if err != nil {
		return nil, 0, [32]byte{}, err
	}
	defer func() { _ = f.Close() }()
	j := &Journal{f: f, head: seed(label)}
	payloads, err := j.load(label)
	if err != nil {
		return nil, 0, [32]byte{}, fmt.Errorf("persist: %s: %w", path, err)
	}
	return payloads, j.n, j.head, nil
}
