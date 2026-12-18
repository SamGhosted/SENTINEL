// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package policy

import (
	"bytes"
	"path/filepath"
	"testing"

	"github.com/SamGhosted/SENTINEL/ghost/internal/persist"
)

// FuzzIssuanceReplay journals arbitrary records (one per input line) with a
// valid chain and opens the store: no panic, and an accepted journal stays
// accepted after a restart in which the store appends one reservation.
func FuzzIssuanceReplay(f *testing.F) {
	rec := func(d, at, until string, rate, budget string) string {
		return `{"at":"` + at + `","mandate":"m1","digest":"` + d + `000000000000000000000000000000000000000000000000000000000000","rate":` + rate + `,"budget":` + budget + `,"until":"` + until + `"}`
	}
	f.Add([]byte(rec("0100", "2026-01-01T12:00:00Z", "2026-01-01T12:15:00Z", "6", "10") + "\n" +
		rec("0200", "2026-01-01T12:01:00Z", "2026-01-01T12:15:00Z", "4", "10") + "\n" +
		rec("0300", "2026-01-01T12:20:00Z", "2026-01-01T12:30:00Z", "10", "10")))
	f.Add([]byte(rec("0100", "2026-01-01T12:00:00Z", "2026-01-01T12:15:00Z", "6", "10") + "\n" +
		rec("0100", "2026-01-01T13:00:00Z", "2026-01-01T13:15:00Z", "1", "10")))
	f.Fuzz(func(t *testing.T, in []byte) {
		p := filepath.Join(t.TempDir(), "i.jsonl")
		j, _, err := persist.Open(p, IssuanceJournalName)
		if err != nil {
			t.Fatal(err)
		}
		for _, l := range bytes.Split(in, []byte("\n")) {
			_ = j.Append(l)
		}
		_ = j.Close()
		s, err := OpenFileIssuanceStore(p)
		if err != nil {
			return
		}
		_ = s.Reserve(t.Context(), Reservation{MandateID: "m2", RequestDigest: [32]byte{0xff}, Rate: 1, Budget: 1, Until: tn.Add(1e12)}, tn)
		_ = s.Close()
		s, err = OpenFileIssuanceStore(p)
		if err != nil {
			t.Fatalf("accepted journal refused after a restart: %v", err)
		}
		_ = s.Close()
	})
}
