// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package pdf

import (
	"bytes"
	"compress/zlib"
	"io"
	"math"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

var t0 = time.Date(2026, 11, 27, 9, 0, 0, 0, time.UTC)

// checkStructure verifies the cross-reference table: every offset points at
// its object, startxref at the table.
func checkStructure(t *testing.T, b []byte) int {
	t.Helper()
	if !bytes.HasPrefix(b, []byte("%PDF-1.4\n")) || !bytes.HasSuffix(b, []byte("%%EOF\n")) {
		t.Fatal("header or trailer missing")
	}
	m := regexp.MustCompile(`startxref\n(\d+)\n%%EOF\n$`).FindSubmatch(b)
	if m == nil {
		t.Fatal("no startxref")
	}
	x, _ := strconv.Atoi(string(m[1]))
	if !bytes.HasPrefix(b[x:], []byte("xref\n")) {
		t.Fatal("startxref does not point at the table")
	}
	lines := strings.Split(string(b[x:]), "\n")
	var n int
	_, _ = fmtSscan(lines[1], &n)
	for i := 1; i < n; i++ {
		off, _ := strconv.Atoi(lines[2+i][:10])
		want := strconv.Itoa(i) + " 0 obj"
		if !bytes.HasPrefix(b[off:], []byte(want)) {
			t.Fatalf("object %d not at %d", i, off)
		}
	}
	return n
}

func fmtSscan(s string, n *int) (int, error) {
	f := strings.Fields(s)
	v, err := strconv.Atoi(f[1])
	*n = v
	return 1, err
}

// streams returns the decompressed content of every page.
func streams(t *testing.T, b []byte) string {
	var out strings.Builder
	re := regexp.MustCompile(`(?s)/FlateDecode >>\nstream\n(.*?)\nendstream`)
	for _, m := range re.FindAllSubmatch(b, -1) {
		zr, err := zlib.NewReader(bytes.NewReader(m[1]))
		if err != nil {
			t.Fatal(err)
		}
		c, _ := io.ReadAll(zr)
		out.Write(c)
	}
	return out.String()
}

func TestDocument(t *testing.T) {
	d := New("Rapport (direction)", t0)
	d.SetFooter("GHOST — Exemple SARL")
	d.H1("Synthèse pour la direction")
	d.KeyFigures([][2]string{{"72/100", "score global"}, {"5", "risques principaux"}})
	d.P("Le score progresse de 16 à 72 sur l'année. Coût estimé : 1 200 € — « priorité » (urgent) \\ fin.")
	d.Bullets([]string{"Mettre à jour le serveur lnx", "Activer la double authentification"})
	d.Table([]string{"Machine", "Score"}, [][]string{{"lnx", "77"}, {"web", "64"}}, []float64{3, 1})
	d.Chart("Évolution du score", []string{"déc.", "janv.", "févr."}, []Series{{"global", []float64{16, math.NaN(), 72}}}, 0, 100)
	b := d.Bytes()
	checkStructure(t, b)
	c := streams(t, b)
	// Accents in WinAnsi, parentheses and backslash escaped, euro mapped.
	if !strings.Contains(c, "Synth\xe8se") || !strings.Contains(c, "\\(urgent\\)") || !strings.Contains(c, "\\\\") || !strings.Contains(c, "\x80") {
		t.Fatalf("content: %q", c[:200])
	}
	if !strings.Contains(c, "page 1/1") {
		t.Fatal("footer missing")
	}
	if !bytes.Equal(b, New("Rapport (direction)", t0).withSame(d)) {
		t.Fatal("output not deterministic")
	}
}

// withSame rebuilds the same document (determinism check).
func (d *Doc) withSame(o *Doc) []byte {
	d.SetFooter("GHOST — Exemple SARL")
	d.H1("Synthèse pour la direction")
	d.KeyFigures([][2]string{{"72/100", "score global"}, {"5", "risques principaux"}})
	d.P("Le score progresse de 16 à 72 sur l'année. Coût estimé : 1 200 € — « priorité » (urgent) \\ fin.")
	d.Bullets([]string{"Mettre à jour le serveur lnx", "Activer la double authentification"})
	d.Table([]string{"Machine", "Score"}, [][]string{{"lnx", "77"}, {"web", "64"}}, []float64{3, 1})
	d.Chart("Évolution du score", []string{"déc.", "janv.", "févr."}, []Series{{"global", []float64{16, math.NaN(), 72}}}, 0, 100)
	return d.Bytes()
}

func TestPagesAndBounds(t *testing.T) {
	d := New("long", t0)
	for i := 0; i < 400; i++ {
		d.P(strings.Repeat("mot ", 60))
	}
	if d.Pages() < 10 {
		t.Fatalf("%d pages", d.Pages())
	}
	checkStructure(t, d.Bytes())
	huge := New("huge", t0)
	for i := 0; i < 3000; i++ {
		huge.P(strings.Repeat("x", 3000)) // one unbreakable word, cut
	}
	if huge.Pages() > MaxPages {
		t.Fatalf("%d pages", huge.Pages())
	}
	for _, l := range wrap(strings.Repeat("W", 500), fontRegular, 10, 100) {
		if width(l, fontRegular, 10) > 100 {
			t.Fatalf("line too wide: %q", l)
		}
	}
}

// Whatever a finding says, the structure stays valid.
func FuzzText(f *testing.F) {
	f.Add("(\\) endstream endobj %%EOF \x00 ☃ €")
	f.Fuzz(func(t *testing.T, s string) {
		d := New(s, t0)
		d.H1(s)
		d.P(s)
		d.Table([]string{s}, [][]string{{s}}, nil)
		b := d.Bytes()
		checkStructure(t, b)
		if bytes.Count(b, []byte("\nendstream\nendobj\n")) != d.Pages() {
			t.Fatal("text escaped the stream")
		}
	})
}
