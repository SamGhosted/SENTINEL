// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package console

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/codeaudit"
)

// TestCodeReview: a code report is uploaded, an issue marked as a false
// positive leaves the findings set, a reader cannot review.
func TestCodeReview(t *testing.T) {
	w, h, users := setup(t)
	rep, err := codeaudit.Run(context.Background(), "../codeaudit/testdata/corpus", "corpus", codeaudit.Options{}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(rep)
	admin := login(t, h, "sam", users["sam"])
	if r := admin.do("POST", "/api/code", raw); r.Code != 200 {
		t.Fatalf("upload: %d %s", r.Code, r.Body)
	}
	count := func() int {
		b, err := os.ReadFile(filepath.Join(w.Dir, "sets", "code-corpus.json"))
		if err != nil {
			t.Fatal(err)
		}
		return strings.Count(string(b), `"engine": "codeaudit"`)
	}
	before := count()
	id := rep.Issues[0].ID
	if r := admin.do("POST", "/api/code/review", map[string]string{"ID": id, "Status": "false-positive"}); r.Code != 400 {
		t.Fatalf("no justification: %d", r.Code)
	}
	if r := admin.do("POST", "/api/code/review", map[string]string{"ID": id, "Status": "false-positive", "Note": "valeur de test"}); r.Code != 200 {
		t.Fatalf("review: %d %s", r.Code, r.Body)
	}
	if count() != before-1 {
		t.Fatalf("findings %d -> %d", before, count())
	}
	reader := login(t, h, "lea", users["lea"])
	if r := reader.do("POST", "/api/code/review", map[string]string{"ID": id, "Status": "confirmed"}); r.Code != 403 {
		t.Fatalf("reader review: %d", r.Code)
	}
	r := reader.do("GET", "/api/code", nil)
	var got struct{ Reports []codeaudit.Report }
	json.Unmarshal(r.Body.Bytes(), &got)
	if len(got.Reports) != 1 || got.Reports[0].Issues[0].Status != codeaudit.StatusFalsePositive || got.Reports[0].Issues[0].Reviewer != "sam" {
		t.Fatalf("%s", r.Body)
	}
}
