// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package console

import (
	"strings"
	"testing"
	"time"
)

// B20: no score without its detail. Every score the console draws with a
// gauge comes with whyScore, and the overview sends its factors.
func TestB20ScoresExplained(t *testing.T) {
	b, err := webFS.ReadFile("web/views.js")
	if err != nil {
		t.Fatal(err)
	}
	js := string(b)
	for _, view := range []string{"posture:", "indicateurs:", "V.direction", "Niveau de préparation"} {
		i := strings.Index(js, view)
		if i < 0 {
			t.Fatalf("%s not found", view)
		}
		if !strings.Contains(js[i:i+900], "whyScore(") {
			t.Errorf("%s: score without its factors", view)
		}
	}
	dir := t.TempDir() + "/demo"
	if err := PrepareDemo(dir, time.Now()); err != nil {
		t.Fatal(err)
	}
	w, err := OpenWorkspace(dir, "Exemple SARL")
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	now := time.Now()
	if _, err := FillDemo(w, now); err != nil {
		t.Fatal(err)
	}
	o := w.Snapshot(now)
	if o.Score == 0 || len(o.Factors) == 0 {
		t.Fatalf("score %d with %d factors", o.Score, len(o.Factors))
	}
	sum := 0
	for _, f := range o.Factors {
		if f.Source == "" || f.Detail == "" {
			t.Errorf("factor without source or detail: %+v", f)
		}
		sum += f.Value
	}
	if got := sum / len(o.Factors); got != o.Score {
		t.Errorf("score %d is not the mean of its factors (%d)", o.Score, got)
	}
}
