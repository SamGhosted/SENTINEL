// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package notify

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
)

// spool keeps the messages not yet delivered on disk (audit AUD-10), so
// that a restart does not lose them: an append-only file of "queued" and
// "done" records, fsynced on every queued record, compacted at start.
type spool struct {
	mu   sync.Mutex
	f    *os.File
	path string
	next uint64
}

type spoolRec struct {
	Op       string   `json:"op"` // q (queued) or d (done)
	ID       uint64   `json:"id"`
	Channel  string   `json:"ch,omitempty"`
	Fallback string   `json:"fb,omitempty"`
	Msg      *Message `json:"m,omitempty"`
}

// SpoolFile is the name of the spool in the queue directory.
const SpoolFile = "notify-spool.jsonl"

// maxSpoolPending bounds the messages replayed at start.
const maxSpoolPending = 100_000

// openSpool reads the spool, keeps what was queued and never done, and
// rewrites the file with only those (compaction).
func openSpool(dir string) (*spool, []spoolRec, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, nil, err
	}
	path := filepath.Join(dir, SpoolFile)
	pending := map[uint64]spoolRec{}
	var max uint64
	if f, err := os.Open(path); err == nil { // #nosec G304 -- the notification spool of the instance
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
		for sc.Scan() {
			var r spoolRec
			if json.Unmarshal(sc.Bytes(), &r) != nil {
				continue // a torn last line after a crash
			}
			if r.ID > max {
				max = r.ID
			}
			switch r.Op {
			case "q":
				if r.Msg != nil && len(pending) < maxSpoolPending {
					pending[r.ID] = r
				}
			case "d":
				delete(pending, r.ID)
			}
		}
		_ = f.Close()
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, nil, err
	}
	list := make([]spoolRec, 0, len(pending))
	for _, r := range pending {
		list = append(list, r)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].ID < list[j].ID })
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600) // #nosec G304 -- the notification spool of the instance
	if err != nil {
		return nil, nil, err
	}
	w := bufio.NewWriter(f)
	for _, r := range list {
		b, _ := json.Marshal(r)
		_, _ = w.Write(append(b, '\n'))
	}
	if err := w.Flush(); err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	_ = f.Close()
	if err := os.Rename(tmp, path); err != nil {
		return nil, nil, err
	}
	af, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0o600) // #nosec G304 -- the notification spool of the instance
	if err != nil {
		return nil, nil, err
	}
	return &spool{f: af, path: path, next: max + 1}, list, nil
}

func (s *spool) write(r spoolRec, sync bool) error {
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	if _, err := s.f.Write(append(b, '\n')); err != nil {
		return fmt.Errorf("notify spool: %w", err)
	}
	if sync {
		return s.f.Sync()
	}
	return nil
}

// queue records a message before it enters a delivery queue; it returns
// its identifier.
func (s *spool) queue(channel, fallback string, m Message) (uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	id := s.next
	s.next++
	return id, s.write(spoolRec{Op: "q", ID: id, Channel: channel, Fallback: fallback, Msg: &m}, true)
}

// done records that a message left the queue for good (delivered, given
// up, or handed to its fallback, itself queued first).
func (s *spool) done(id uint64) {
	if id == 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = s.write(spoolRec{Op: "d", ID: id}, false)
}

func (s *spool) close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = s.f.Sync()
	_ = s.f.Close()
}
