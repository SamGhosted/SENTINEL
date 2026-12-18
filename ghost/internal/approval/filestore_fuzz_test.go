// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package approval

import (
	"bytes"
	"path/filepath"
	"testing"

	"github.com/SamGhosted/SENTINEL/ghost/internal/persist"
)

// FuzzFileStoreReplay journals arbitrary records (one per input line) with
// a valid chain and opens the store: no input may panic, and a journal the
// store accepts must be accepted again after a restart in which the store
// appends one more record of its own.
func FuzzFileStoreReplay(f *testing.F) {
	d := hexd([32]byte{1})
	at := `"2026-01-01T12:00:00Z"`
	f.Add([]byte(`{"op":"add","at":` + at + `,"approval":{"digest":"` + d + `","approver":"alice","client_side":false,"approved_at":` + at + `,"expires_at":"2026-01-01T13:00:00Z","revoked":false,"signer":"alice","key_id":"k","signed_at":` + at + `,"signature":"AQID"}}
{"op":"revoke","at":` + at + `,"digest":"` + d + `","approver":"alice"}
{"op":"refuse","at":` + at + `,"digest":"` + d + `","approver":"bob"}
{"op":"engage","at":` + at + `,"org":"o"}
{"op":"start","at":` + at + `,"digest":"` + d + `"}`))
	f.Add([]byte(`{"op":"start","at":` + at + `,"digest":"` + d + `"}
{"op":"revoke","at":` + at + `,"digest":"` + d + `","approver":"alice"}`))
	f.Fuzz(func(t *testing.T, in []byte) {
		p := filepath.Join(t.TempDir(), "a.jsonl")
		j, _, err := persist.Open(p, JournalName)
		if err != nil {
			t.Fatal(err)
		}
		for _, l := range bytes.Split(in, []byte("\n")) {
			_ = j.Append(l)
		}
		_ = j.Close()
		s, err := OpenFileStore(p)
		if err != nil {
			return
		}
		if err := s.RecordStart(t.Context(), [32]byte{9}); err != nil {
			t.Fatal(err)
		}
		_ = s.Close()
		s, err = OpenFileStore(p)
		if err != nil {
			t.Fatalf("accepted journal refused after a restart: %v", err)
		}
		_ = s.Close()
	})
}
