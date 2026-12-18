// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package pkgvuln

import (
	"bufio"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
)

// IndexFormat identifies a compact index: the advisories of ONE ecosystem
// release extracted from an OSV archive, one JSON object per line, gzip.
// Reading it takes seconds where the full archive takes minutes.
const IndexFormat = "ghost.osvindex.v1"

type indexHeader struct {
	Format    string `json:"format"`
	Ecosystem string `json:"ecosystem"`
	Records   int    `json:"records"`
	Skipped   int    `json:"skipped"`
	Source    string `json:"source_sha256"`
	Built     string `json:"built"`
}

// WriteIndex writes db (read with a nil filter: every package) as an index.
func WriteIndex(w io.Writer, db Database, sourceSHA, built string) error {
	zw := gzip.NewWriter(w)
	enc := json.NewEncoder(zw)
	if err := enc.Encode(indexHeader{Format: IndexFormat, Ecosystem: db.Ecosystem, Records: db.Records, Skipped: db.Skipped, Source: sourceSHA, Built: built}); err != nil {
		return err
	}
	names := make([]string, 0, len(db.ByPackage))
	for n := range db.ByPackage {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		for _, a := range db.ByPackage[n] {
			if err := enc.Encode(a); err != nil {
				return err
			}
		}
	}
	return zw.Close()
}

// IndexWriter streams advisories into an index; Close writes the header
// (counts known only at the end) as a first gzip member before the body
// (gzip readers read the members as one stream).
type IndexWriter struct {
	body    io.Writer
	zw      *gzip.Writer
	enc     *json.Encoder
	Entries int
}

// NewIndexWriter writes the advisories to body (a temporary file).
func NewIndexWriter(body io.Writer) *IndexWriter {
	zw := gzip.NewWriter(body)
	return &IndexWriter{body: body, zw: zw, enc: json.NewEncoder(zw)}
}

// Add appends one advisory.
func (w *IndexWriter) Add(a Advisory) error { w.Entries++; return w.enc.Encode(a) }

// Finish closes the body and writes header then body to out.
func (w *IndexWriter) Finish(out io.Writer, body io.Reader, ecosystem string, records, skipped int, sourceSHA, built string) error {
	if err := w.zw.Close(); err != nil {
		return err
	}
	hz := gzip.NewWriter(out)
	if err := json.NewEncoder(hz).Encode(indexHeader{Format: IndexFormat, Ecosystem: ecosystem, Records: records, Skipped: skipped, Source: sourceSHA, Built: built}); err != nil {
		return err
	}
	if err := hz.Close(); err != nil {
		return err
	}
	if body == nil { // the caller copies the body itself
		return nil
	}
	_, err := io.Copy(out, body)
	return err
}

// ReadIndex loads the advisories of the wanted packages from an index.
func ReadIndex(r io.Reader, ecosystem string, wanted map[string]bool) (Database, string, error) {
	zr, err := gzip.NewReader(r)
	if err != nil {
		return Database{}, "", fmt.Errorf("pkgvuln: not an index: %w", err)
	}
	sc := bufio.NewScanner(zr)
	sc.Buffer(make([]byte, 0, 1<<20), MaxRecordBytes)
	if !sc.Scan() {
		return Database{}, "", errors.New("pkgvuln: empty index")
	}
	var h indexHeader
	if err := json.Unmarshal(sc.Bytes(), &h); err != nil || h.Format != IndexFormat {
		return Database{}, "", errors.New("pkgvuln: not a " + IndexFormat + " file")
	}
	if h.Ecosystem != ecosystem {
		return Database{}, "", fmt.Errorf("pkgvuln: index is for %q, not %q", h.Ecosystem, ecosystem)
	}
	db := Database{Ecosystem: h.Ecosystem, Records: h.Records, Skipped: h.Skipped, ByPackage: map[string][]Advisory{}}
	for sc.Scan() {
		var a Advisory
		if err := json.Unmarshal(sc.Bytes(), &a); err != nil {
			return Database{}, "", fmt.Errorf("pkgvuln: damaged index: %w", err)
		}
		if wanted[a.Package] {
			db.ByPackage[a.Package] = append(db.ByPackage[a.Package], a)
		}
	}
	if err := sc.Err(); err != nil {
		return Database{}, "", fmt.Errorf("pkgvuln: damaged index: %w", err)
	}
	return db, h.Built, nil
}

// File names of the exploitation catalogues kept next to the indexes.
const (
	KEVFile  = "kev.json"
	EPSSFile = "epss.csv.gz"
)
