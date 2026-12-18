// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package cases

import (
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/persist"
)

// Review (D16, palier D): the case book is re-validated when opened (it is
// chained, not signed). An entry that could not have been recorded — an
// artifact whose digest is a path, an unknown status, an opening without a
// valid organization — refuses the opening rather than being trusted.
func TestReviewBookEntriesChecked(t *testing.T) {
	at := time.Date(2026, 11, 6, 9, 0, 0, 0, time.UTC)
	open := Entry{Case: "case-0123456789abcdef", N: 1, Kind: KindOpened, By: "ana", At: at,
		Data: map[string]string{"org": "acme", "title": "t", "severity": "high"}}
	for name, bad := range map[string]Entry{
		"artifact path": {Case: open.Case, N: 2, Kind: KindCollected, By: "ana", At: at, Data: map[string]string{
			"artifact": "art-../../../etc/pa", "digest": "../../../etc/passwd", "size": "10", "events": "1"}},
		"status":         {Case: open.Case, N: 2, Kind: KindStatus, By: "ana", At: at, Data: map[string]string{"status": "gone"}},
		"no author":      {Case: open.Case, N: 2, Kind: KindNote, At: at, Data: map[string]string{"text": "x"}},
		"opening org":    {Case: "case-1123456789abcdef", N: 1, Kind: KindOpened, By: "ana", At: at, Data: map[string]string{"org": "", "title": "t", "severity": "high"}},
		"linked garbage": {Case: open.Case, N: 2, Kind: KindLinked, By: "ana", At: at, Data: map[string]string{"alert": "x"}},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			j, _, err := persist.Open(filepath.Join(dir, "book.jsonl"), label)
			if err != nil {
				t.Fatal(err)
			}
			for _, e := range []Entry{open, bad} {
				raw, _ := json.Marshal(e)
				if err := j.Append(raw); err != nil {
					t.Fatal(err)
				}
			}
			_ = j.Close()
			r := newRig(t)
			if b, err := Open(Config{Dir: dir, Journal: r.l.fn, Clock: r.clk}); err == nil {
				_ = b.Close()
				t.Fatal("book opened")
			}
		})
	}
}
