// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package hunt

import (
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/SamGhosted/SENTINEL/ghost/internal/persist"
)

// Review (D16, palier D): a saved query is checked when it is saved, not
// at every run; the book is re-validated when opened (it is chained, not
// signed): an entry that could not have been saved — invalid, or moving a
// hypothesis to another organization — refuses the opening.
func TestReviewSavedQueryAndBookChecked(t *testing.T) {
	r := newRig(t)
	h := template("rare-processes", "acme")
	h.Query.Host = "not a host/with space"
	if _, err := r.b.Save(ctx, h, "ana"); err == nil {
		t.Fatal("invalid saved query accepted")
	}
	h = template("rare-processes", "acme")
	saved, err := r.b.Save(ctx, h, "ana")
	if err != nil {
		t.Fatal(err)
	}
	_ = r.b.Close()

	moved := saved
	moved.Version, moved.Org, moved.Query.Org = 2, "other", "other"
	bad := saved
	bad.ID, bad.Version, bad.Query.Limit = "huge", 1, 1_000_000
	for name, entry := range map[string]Hypothesis{"other organization": moved, "invalid": bad} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			j, _, err := persist.Open(filepath.Join(dir, "book.jsonl"), label)
			if err != nil {
				t.Fatal(err)
			}
			for _, x := range []Hypothesis{saved, entry} {
				raw, _ := json.Marshal(x)
				if err := j.Append(raw); err != nil {
					t.Fatal(err)
				}
			}
			_ = j.Close()
			if b, err := Open(Config{Dir: dir, Journal: r.l.fn, Clock: r.clk}); err == nil {
				_ = b.Close()
				t.Fatal("book opened")
			}
		})
	}
}
