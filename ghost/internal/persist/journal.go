// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package persist

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sync"
)

// MaxLine bounds one journal line; a longer one is corruption.
const MaxLine = 1 << 20

// maxFile bounds a journal file read at start (fail closed rather than
// exhaust memory).
const maxFile = 1 << 30

type line struct {
	N    uint64          `json:"n"`
	Prev string          `json:"p"`
	Data json.RawMessage `json:"d"`
	Hash string          `json:"h"`
}

// Journal is an open, locked journal file.
type Journal struct {
	mu     sync.Mutex
	f      *os.File
	unlock func()
	n      uint64
	head   [32]byte
	broken error
	closed bool
	size   int64        // length of the verified file: where a failed append is cut back to
	sync   func() error // f.Sync; replaced in tests to simulate a failing disk
}

func seed(label string) [32]byte {
	return sha256.Sum256([]byte("ghost-journal-v1\x00" + label))
}

func chain(prev [32]byte, n uint64, data []byte) [32]byte {
	h := sha256.New()
	h.Write(prev[:])
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], n)
	h.Write(b[:])
	h.Write(data)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func checkMode(path string, dir bool) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	return checkInfo(path, fi, dir)
}

// checkInfo is checkMode on file information already obtained (Lstat of the
// path, or Stat of the open descriptor, which closes the window between the
// check and the open).
func checkInfo(path string, fi os.FileInfo, dir bool) error {
	switch {
	case fi.Mode()&os.ModeSymlink != 0:
		return fmt.Errorf("persist: %s: a symbolic link is refused", path)
	case dir && !fi.IsDir(), !dir && !fi.Mode().IsRegular():
		return fmt.Errorf("persist: %s: unexpected file type", path)
	case runtime.GOOS != "windows" && fi.Mode().Perm()&0o022 != 0:
		return fmt.Errorf("persist: %s: writable by other users (mode %v)", path, fi.Mode().Perm())
	}
	return nil
}

// Open locks and reads the journal at path, creating it (and its directory)
// if missing. label names the store and is bound into the chain. It returns
// the verified payloads in order. Any defect is an error and nothing stays
// locked.
func Open(path, label string) (*Journal, [][]byte, error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, nil, err
	}
	if err := checkMode(dir, true); err != nil {
		return nil, nil, err
	}
	unlock, err := lockFile(path + ".lock")
	if err != nil {
		return nil, nil, err
	}
	ok := false
	defer func() {
		if !ok {
			unlock()
		}
	}()
	_, statErr := os.Lstat(path)
	created := errors.Is(statErr, os.ErrNotExist)
	if statErr != nil && !created {
		return nil, nil, statErr
	}
	if !created {
		if err := checkMode(path, false); err != nil {
			return nil, nil, err
		}
	}
	f, err := os.OpenFile(path, os.O_RDWR|os.O_APPEND|os.O_CREATE|noFollow, 0o600) // #nosec G304 -- state directory
	if err != nil {
		return nil, nil, err
	}
	defer func() {
		if !ok {
			_ = f.Close()
		}
	}()
	j := &Journal{f: f, unlock: unlock, head: seed(label)}
	j.sync = f.Sync
	payloads, err := j.load(label)
	if err != nil {
		return nil, nil, fmt.Errorf("persist: %s: %w; refusing to start", filepath.Base(path), err)
	}
	if created {
		if err := syncDir(dir); err != nil {
			return nil, nil, err
		}
	}
	ok = true
	return j, payloads, nil
}

func (j *Journal) load(label string) ([][]byte, error) {
	fi, err := j.f.Stat()
	if err != nil {
		return nil, err
	}
	if fi.Size() > maxFile {
		return nil, fmt.Errorf("larger than %d bytes", maxFile)
	}
	if err := checkInfo(j.f.Name(), fi, false); err != nil {
		return nil, err
	}
	j.size = fi.Size()
	r := bufio.NewReaderSize(io.LimitReader(j.f, maxFile+1), 64<<10)
	var out [][]byte
	prev := seed(label)
	for {
		raw, err := readLine(r)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		var l line
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&l); err != nil {
			return nil, fmt.Errorf("entry %d unreadable: %w", j.n+1, err)
		}
		if dec.More() {
			return nil, fmt.Errorf("entry %d: trailing data", j.n+1)
		}
		if l.N != j.n+1 {
			return nil, fmt.Errorf("entry %d out of sequence (found %d)", j.n+1, l.N)
		}
		if l.Prev != hex.EncodeToString(prev[:]) {
			return nil, fmt.Errorf("entry %d: broken chain", l.N)
		}
		want := chain(prev, l.N, l.Data)
		if l.Hash != hex.EncodeToString(want[:]) {
			return nil, fmt.Errorf("entry %d: hash mismatch", l.N)
		}
		out = append(out, append([]byte(nil), l.Data...))
		prev, j.n = want, l.N
	}
	if pos, err := j.f.Seek(0, io.SeekCurrent); err != nil {
		return nil, err
	} else if pos != j.size {
		return nil, errors.New("file changed while being read")
	}
	j.head = prev
	return out, nil
}

// readLine returns one complete, newline-terminated line without its
// newline; io.EOF only at a clean end. A final line lacking its newline (a
// torn write) is an error.
func readLine(r *bufio.Reader) ([]byte, error) {
	var buf []byte
	for {
		chunk, err := r.ReadSlice('\n')
		buf = append(buf, chunk...)
		if len(buf) > MaxLine {
			return nil, errors.New("line too long")
		}
		switch {
		case err == nil:
			return buf[:len(buf)-1], nil
		case errors.Is(err, bufio.ErrBufferFull):
			continue
		case errors.Is(err, io.EOF):
			if len(buf) == 0 {
				return nil, io.EOF
			}
			return nil, errors.New("truncated last entry")
		default:
			return nil, err
		}
	}
}

// Append writes data (one JSON value) as the next entry and fsyncs it. If it
// returns an error the entry must be treated as not recorded, and the
// journal accepts no further append.
//
// The payload is stored, and hashed, in the canonical form encoding/json
// gives it when embedding it in the line (compact, HTML-escaped), so what is
// hashed is byte for byte what is read back at the next start.
func (j *Journal) Append(data []byte) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.closed {
		return errors.New("persist: journal is closed")
	}
	if j.broken != nil {
		return fmt.Errorf("persist: journal unusable after an earlier failure: %w", j.broken)
	}
	if !json.Valid(data) {
		return errors.New("persist: payload is not valid JSON")
	}
	canon, err := json.Marshal(json.RawMessage(data))
	if err != nil {
		return err
	}
	n := j.n + 1
	h := chain(j.head, n, canon)
	b, err := json.Marshal(line{N: n, Prev: hex.EncodeToString(j.head[:]), Data: canon, Hash: hex.EncodeToString(h[:])})
	if err != nil {
		return err
	}
	// Self-check: the line must read back as written (fail closed before
	// anything reaches the disk).
	var back line
	if err := json.Unmarshal(b, &back); err != nil || !bytes.Equal(back.Data, canon) {
		return errors.New("persist: entry does not round-trip")
	}
	b = append(b, '\n')
	if len(b) > MaxLine {
		return errors.New("persist: entry too large")
	}
	if _, err := j.f.Write(b); err != nil {
		return j.fail(err)
	}
	if err := j.sync(); err != nil {
		return j.fail(err)
	}
	j.n, j.head, j.size = n, h, j.size+int64(len(b))
	return nil
}

// fail poisons the journal after a failed write or fsync and cuts the file
// back to its last acknowledged entry, so that an entry reported as not
// recorded does not reappear at the next start (best effort: if the cut
// fails too, a torn last line makes the next start refuse, fail closed).
func (j *Journal) fail(err error) error {
	j.broken = err
	if terr := j.f.Truncate(j.size); terr == nil {
		_ = j.f.Sync()
	} else {
		err = errors.Join(err, fmt.Errorf("persist: could not cut back the failed entry: %w", terr))
		j.broken = err
	}
	return err
}

// Close releases the file and the lock.
func (j *Journal) Close() error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.closed {
		return nil
	}
	j.closed = true
	err := j.f.Close()
	j.unlock()
	return err
}

func syncDir(dir string) error {
	d, err := os.Open(dir) // #nosec G304 -- state directory
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	if err := d.Sync(); err != nil && runtime.GOOS != "windows" {
		return err
	}
	return nil
}
