// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package pdf writes simple PDF 1.4 documents in pure Go (evolution E11):
// headings, paragraphs, bullet lists, tables, line charts, page breaks, in
// the standard Helvetica fonts with the WinAnsi encoding (French accents,
// euro sign, typographic quotes). It is layout only, without any
// cryptography: a report is sealed (Ed25519) and time-stamped (RFC 3161)
// afterwards, like the HTML reports.
//
// The output is deterministic for the same input (the creation date is
// given), so a report can be rebuilt and compared byte for byte. Text is
// escaped; characters outside WinAnsi become "?": nothing a finding
// contains can alter the document structure.
package pdf

import (
	"bytes"
	"compress/zlib"
	"fmt"
	"math"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// A4 page and margins, in points.
const (
	PageW   = 595.28
	PageH   = 841.89
	Margin  = 50.0
	Content = PageW - 2*Margin
)

// MaxPages bounds a document.
const MaxPages = 500

// Doc is a document being written.
type Doc struct {
	title   string
	created time.Time
	pages   []*bytes.Buffer
	cur     *bytes.Buffer
	y       float64 // current baseline, from the top
	footer  string
	full    bool // MaxPages reached: further content is dropped
}

// New starts a document.
func New(title string, created time.Time) *Doc {
	d := &Doc{title: title, created: created.UTC()}
	d.newPage()
	return d
}

// SetFooter sets the text printed at the bottom of every page (with the
// page number).
func (d *Doc) SetFooter(s string) { d.footer = s }

func (d *Doc) newPage() {
	if len(d.pages) >= MaxPages {
		d.full = true
		return
	}
	d.cur = &bytes.Buffer{}
	d.pages = append(d.pages, d.cur)
	d.y = Margin
}

// room ensures h points are left on the page, else starts a new one.
func (d *Doc) room(h float64) bool {
	if d.full {
		return false
	}
	if d.y+h > PageH-Margin-20 {
		d.newPage()
	}
	return !d.full
}

const (
	fontRegular = "F1"
	fontBold    = "F2"
)

// text draws one line at (x, y from top).
func (d *Doc) text(x, y float64, font string, size float64, s string, rgb [3]float64) {
	fmt.Fprintf(d.cur, "BT %.3f %.3f %.3f rg /%s %.1f Tf %.2f %.2f Td (%s) Tj ET\n", rgb[0], rgb[1], rgb[2], font, size, x, PageH-y, escape(encode(s)))
}

var black = [3]float64{0, 0, 0}

// Heading levels.
func (d *Doc) H1(s string) { d.heading(s, 18, 10) }
func (d *Doc) H2(s string) { d.heading(s, 13.5, 6) }

func (d *Doc) heading(s string, size, after float64) {
	lines := wrap(s, fontBold, size, Content)
	if !d.room(float64(len(lines))*size*1.3 + after + size) {
		return
	}
	d.y += size * 0.6
	for _, l := range lines {
		d.y += size * 1.25
		d.text(Margin, d.y, fontBold, size, l, [3]float64{0.08, 0.16, 0.32})
	}
	d.y += after
}

// P writes a paragraph (10 pt), wrapped to the content width.
func (d *Doc) P(s string) { d.para(s, Margin, Content, fontRegular, 10, black) }

// Note writes a small grey paragraph.
func (d *Doc) Note(s string) {
	d.para(s, Margin, Content, fontRegular, 8.5, [3]float64{0.35, 0.35, 0.35})
}

func (d *Doc) para(s string, x, width float64, font string, size float64, rgb [3]float64) {
	if d.full {
		return
	}
	for _, l := range wrap(s, font, size, width) {
		if !d.room(size * 1.35) {
			return
		}
		d.y += size * 1.35
		d.text(x, d.y, font, size, l, rgb)
	}
	d.y += size * 0.5
}

// Bullets writes a list.
func (d *Doc) Bullets(items []string) {
	for _, it := range items {
		lines := wrap(it, fontRegular, 10, Content-14)
		for i, l := range lines {
			if !d.room(13.5) {
				return
			}
			d.y += 13.5
			if i == 0 {
				d.text(Margin+2, d.y, fontRegular, 10, "•", black)
			}
			d.text(Margin+14, d.y, fontRegular, 10, l, black)
		}
	}
	d.y += 5
}

// KeyFigures writes a row of large figures with their labels (a
// management dashboard).
func (d *Doc) KeyFigures(figs [][2]string) {
	if len(figs) == 0 || !d.room(52) {
		return
	}
	w := Content / float64(len(figs))
	top := d.y + 6
	for i, f := range figs {
		x := Margin + float64(i)*w
		fmt.Fprintf(d.cur, "0.93 0.95 0.98 rg %.2f %.2f %.2f %.2f re f\n", x+2, PageH-top-44, w-4, 44.0)
		d.text(x+8, top+22, fontBold, 18, f[0], [3]float64{0.08, 0.16, 0.32})
		for j, l := range wrap(f[1], fontRegular, 8, w-14) {
			if j < 2 {
				d.text(x+8, top+33+float64(j)*9, fontRegular, 8, l, [3]float64{0.3, 0.3, 0.3})
			}
		}
	}
	d.y = top + 52
}

// Table writes a table; widths are fractions of the content width (they
// are normalised). Cells are wrapped; a row never spans two pages.
func (d *Doc) Table(head []string, rows [][]string, widths []float64) {
	if len(head) == 0 {
		return
	}
	if len(widths) != len(head) {
		widths = make([]float64, len(head))
		for i := range widths {
			widths[i] = 1
		}
	}
	var sum float64
	for _, w := range widths {
		sum += math.Max(w, 0.01)
	}
	cols := make([]float64, len(head))
	for i, w := range widths {
		cols[i] = Content * math.Max(w, 0.01) / sum
	}
	row := func(cells []string, font string, shade bool) {
		var wrapped [][]string
		n := 1
		for i := range head {
			c := ""
			if i < len(cells) {
				c = cells[i]
			}
			l := wrap(c, font, 8.5, cols[i]-6)
			if len(l) > 12 {
				l = append(l[:11], "…")
			}
			wrapped = append(wrapped, l)
			n = max(n, len(l))
		}
		h := float64(n)*10.5 + 5
		if !d.room(h) {
			return
		}
		if shade {
			fmt.Fprintf(d.cur, "0.88 0.91 0.96 rg %.2f %.2f %.2f %.2f re f\n", Margin, PageH-d.y-h, Content, h)
		}
		x := Margin
		for i, l := range wrapped {
			for j, line := range l {
				d.text(x+3, d.y+10+float64(j)*10.5, font, 8.5, line, black)
			}
			x += cols[i]
		}
		d.y += h
		fmt.Fprintf(d.cur, "0.75 0.78 0.84 RG 0.4 w %.2f %.2f m %.2f %.2f l S\n", Margin, PageH-d.y, Margin+Content, PageH-d.y)
	}
	row(head, fontBold, true)
	for _, r := range rows {
		row(r, fontRegular, false)
	}
	d.y += 8
}

// Series is one line of a chart.
type Series struct {
	Name   string
	Values []float64 // NaN: no value for that point
}

var palette = [][3]float64{{0.13, 0.36, 0.68}, {0.85, 0.45, 0.1}, {0.2, 0.6, 0.3}, {0.6, 0.2, 0.55}, {0.45, 0.45, 0.45}}

// Chart draws a line chart of the series over the labels, between lo and
// hi (for instance 0 and 100 for a score).
func (d *Doc) Chart(title string, labels []string, series []Series, lo, hi float64) {
	const h = 150.0
	if len(labels) == 0 || hi <= lo || !d.room(h+40) {
		return
	}
	d.y += 6
	d.text(Margin, d.y+10, fontBold, 10, title, black)
	top := d.y + 18
	left, width := Margin+28, Content-28
	bottom := top + h
	// Axes and grid.
	fmt.Fprintf(d.cur, "0.85 0.85 0.85 RG 0.4 w\n")
	for i := 0; i <= 4; i++ {
		yy := bottom - h*float64(i)/4
		fmt.Fprintf(d.cur, "%.2f %.2f m %.2f %.2f l S\n", left, PageH-yy, left+width, PageH-yy)
		d.text(Margin, yy+3, fontRegular, 7, fmt.Sprintf("%g", lo+(hi-lo)*float64(i)/4), [3]float64{0.4, 0.4, 0.4})
	}
	step := width / math.Max(float64(len(labels)-1), 1)
	every := int(math.Ceil(float64(len(labels)) / 12))
	for i, l := range labels {
		if i%every == 0 {
			d.text(left+float64(i)*step-8, bottom+11, fontRegular, 6.5, l, [3]float64{0.4, 0.4, 0.4})
		}
	}
	for si, s := range series {
		c := palette[si%len(palette)]
		fmt.Fprintf(d.cur, "%.3f %.3f %.3f RG 1.6 w\n", c[0], c[1], c[2])
		pen := false
		for i, v := range s.Values {
			if i >= len(labels) {
				break
			}
			if math.IsNaN(v) || math.IsInf(v, 0) {
				pen = false
				continue
			}
			v = math.Min(math.Max(v, lo), hi)
			x, yy := left+float64(i)*step, bottom-h*(v-lo)/(hi-lo)
			op := "l"
			if !pen {
				op = "m"
			}
			fmt.Fprintf(d.cur, "%.2f %.2f %s\n", x, PageH-yy, op)
			pen = true
		}
		fmt.Fprintf(d.cur, "S\n")
		d.text(left+float64(si)*110, bottom+24, fontRegular, 8, "— "+s.Name, c)
	}
	d.y = bottom + 32
}

// Bytes writes the whole document.
func (d *Doc) Bytes() []byte {
	var out bytes.Buffer
	var offsets []int
	obj := func(body string) int {
		offsets = append(offsets, out.Len())
		n := len(offsets)
		fmt.Fprintf(&out, "%d 0 obj\n%s\nendobj\n", n, body)
		return n
	}
	out.WriteString("%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
	// 1 catalog, 2 pages (forward), 3-4 fonts, 5 info, then per page:
	// content stream, page.
	obj("<< /Type /Catalog /Pages 2 0 R >>")
	pagesAt := len(offsets)
	offsets = append(offsets, 0) // placeholder for 2
	obj("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>")
	obj("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>")
	date := d.created.Format("20060102150405") + "Z"
	obj(fmt.Sprintf("<< /Title (%s) /Producer (GHOST) /CreationDate (D:%s) >>", escape(encode(d.title)), date))
	var kids []string
	for i, p := range d.pages {
		c := p.String()
		if d.footer != "" {
			c += fmt.Sprintf("BT 0.45 0.45 0.45 rg /F1 7.5 Tf %.2f %.2f Td (%s) Tj ET\n", Margin, 28.0,
				escape(encode(fmt.Sprintf("%s — page %d/%d", d.footer, i+1, len(d.pages)))))
		}
		var z bytes.Buffer
		zw, _ := zlib.NewWriterLevel(&z, zlib.BestCompression)
		_, _ = zw.Write([]byte(c))
		_ = zw.Close()
		cs := obj(fmt.Sprintf("<< /Length %d /Filter /FlateDecode >>\nstream\n%s\nendstream", z.Len(), z.Bytes()))
		pg := obj(fmt.Sprintf("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %.2f %.2f] /Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents %d 0 R >>",
			PageW, PageH, cs))
		kids = append(kids, fmt.Sprintf("%d 0 R", pg))
	}
	offsets[pagesAt] = out.Len()
	fmt.Fprintf(&out, "2 0 obj\n<< /Type /Pages /Kids [%s] /Count %d >>\nendobj\n", strings.Join(kids, " "), len(kids))
	xref := out.Len()
	fmt.Fprintf(&out, "xref\n0 %d\n0000000000 65535 f \n", len(offsets)+1)
	for _, o := range offsets {
		fmt.Fprintf(&out, "%010d 00000 n \n", o)
	}
	fmt.Fprintf(&out, "trailer\n<< /Size %d /Root 1 0 R /Info 5 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(offsets)+1, xref)
	return out.Bytes()
}

// Pages returns the number of pages.
func (d *Doc) Pages() int { return len(d.pages) }

// escape protects a PDF string literal.
func escape(b []byte) string {
	var s strings.Builder
	for _, c := range b {
		switch c {
		case '(', ')', '\\':
			s.WriteByte('\\')
			s.WriteByte(c)
		case '\r', '\n', '\t':
			s.WriteByte(' ')
		default:
			s.WriteByte(c)
		}
	}
	return s.String()
}

// winAnsi maps the characters of the 0x80-0x9F block of WinAnsi.
var winAnsi = map[rune]byte{'€': 0x80, '‚': 0x82, '„': 0x84, '…': 0x85, '‘': 0x91, '’': 0x92, '“': 0x93, '”': 0x94,
	'•': 0x95, '–': 0x96, '—': 0x97, 'œ': 0x9c, 'Œ': 0x8c, 'Š': 0x8a, 'š': 0x9a, 'Ÿ': 0x9f, '™': 0x99}

// encode converts UTF-8 to WinAnsi; other characters become "?", controls
// a space.
func encode(s string) []byte {
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "?")
	}
	out := make([]byte, 0, len(s))
	for _, r := range s {
		switch {
		case r == ' ' || r == ' ' || r == ' ':
			out = append(out, ' ')
		case unicode.IsControl(r):
			out = append(out, ' ')
		case r < 0x80:
			out = append(out, byte(r)) // #nosec G115 -- r < 0x80
		case r >= 0xa0 && r <= 0xff:
			out = append(out, byte(r)) // #nosec G115 -- r <= 0xff
		default:
			if b, ok := winAnsi[r]; ok {
				out = append(out, b)
			} else {
				out = append(out, '?')
			}
		}
	}
	return out
}

// helvetica gives the widths (1/1000 em) of ASCII 32-126.
var helvetica = [95]int{278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278,
	556, 556, 556, 556, 556, 556, 556, 556, 556, 556, 278, 278, 584, 584, 584, 556, 1015,
	667, 667, 722, 722, 667, 611, 778, 722, 278, 500, 667, 556, 833, 722, 778, 667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611,
	278, 278, 278, 469, 556, 333,
	556, 556, 500, 556, 556, 278, 556, 556, 222, 222, 500, 222, 833, 556, 556, 556, 556, 333, 500, 278, 556, 500, 722, 500, 500, 500,
	334, 260, 334, 584}

// width estimates the width of s in points (accented letters take their
// base letter's width; bold is about 6 % wider).
func width(s, font string, size float64) float64 {
	var w int
	for _, r := range s {
		w += runeWidth(r)
	}
	f := float64(w) * size / 1000
	if font == fontBold {
		f *= 1.06
	}
	return f
}

func runeWidth(r rune) int {
	if r >= 32 && r <= 126 {
		return helvetica[r-32]
	}
	switch {
	case strings.ContainsRune("àâäáãå", r):
		return 556
	case strings.ContainsRune("éèêëíìîïóòôöõúùûüçñ", r):
		return 556
	case strings.ContainsRune("ÀÂÄÉÈÊËÎÏÔÖÙÛÜÇ", r):
		return 722
	case r == '—':
		return 1000
	}
	return 556
}

// MaxText bounds the characters of one text block (the rest is cut).
const MaxText = 20000

// wrap cuts s into lines no wider than w. It is linear in the text.
func wrap(s, font string, size, w float64) []string {
	if r := []rune(s); len(r) > MaxText {
		s = string(r[:MaxText]) + "…"
	}
	scale := size / 1000
	if font == fontBold {
		scale *= 1.06
	}
	var lines []string
	for _, para := range strings.Split(s, "\n") {
		words := strings.Fields(para)
		line, lw := "", 0.0
		space := float64(runeWidth(' ')) * scale
		flush := func() {
			lines = append(lines, line)
			line, lw = "", 0
		}
		for _, word := range words {
			ww := width(word, font, size)
			if ww > w { // a word longer than the line is cut
				if line != "" {
					flush()
				}
				var cur []rune
				cw := 0.0
				for _, r := range word {
					rw := float64(runeWidth(r)) * scale
					if cw+rw > w && len(cur) > 0 {
						lines = append(lines, string(cur))
						cur, cw = nil, 0
					}
					cur, cw = append(cur, r), cw+rw
				}
				line, lw = string(cur), cw
				continue
			}
			switch {
			case line == "":
				line, lw = word, ww
			case lw+space+ww > w:
				flush()
				line, lw = word, ww
			default:
				line, lw = line+" "+word, lw+space+ww
			}
		}
		if line != "" || len(words) == 0 {
			lines = append(lines, line)
		}
	}
	return lines
}
