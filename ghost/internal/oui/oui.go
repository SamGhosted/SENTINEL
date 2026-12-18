// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package oui names the manufacturer of a network interface from the first
// three octets of its MAC address (IEEE MA-L registry), for the inventory
// (E3). The table is embedded (oui.tsv.gz, generated from the IEEE public
// CSV by `go generate`) and can be replaced by a newer CSV the administrator
// downloads (Load). Locally administered and multicast addresses have no
// manufacturer: they are never guessed.
package oui

//go:generate go run ./gen -in oui.csv -out oui.tsv.gz

import (
	"bufio"
	"bytes"
	"compress/gzip"
	_ "embed"
	"encoding/csv"
	"errors"
	"io"
	"strings"
	"sync"
)

//go:embed oui.tsv.gz
var embedded []byte

// Table maps a 6-hex-digit prefix (upper case) to an organisation name.
type Table map[string]string

var (
	once sync.Once
	def  Table
)

// Default returns the embedded table.
func Default() Table {
	once.Do(func() {
		def = Table{}
		zr, err := gzip.NewReader(bytes.NewReader(embedded))
		if err != nil {
			return
		}
		sc := bufio.NewScanner(zr)
		for sc.Scan() {
			if p, n, ok := strings.Cut(sc.Text(), "\t"); ok {
				def[p] = n
			}
		}
	})
	return def
}

// Lookup returns the manufacturer of mac ("" when unknown, local or multicast).
func (t Table) Lookup(mac string) string {
	h := strings.ToUpper(strings.NewReplacer(":", "", "-", "", ".", "").Replace(mac))
	if len(h) < 6 {
		return ""
	}
	var first byte
	for _, c := range h[:2] {
		first <<= 4
		switch {
		case c >= '0' && c <= '9':
			first |= byte(c - '0')
		case c >= 'A' && c <= 'F':
			first |= byte(c-'A') + 10
		default:
			return ""
		}
	}
	if first&0x03 != 0 { // multicast or locally administered (random MACs of phones)
		return ""
	}
	return t[h[:6]]
}

// Load reads an IEEE CSV (Registry,Assignment,Organization Name,…), keeping
// MA-L entries. Used by the generator and to refresh the table offline.
func Load(r io.Reader) (Table, error) {
	cr := csv.NewReader(io.LimitReader(r, 64<<20))
	cr.FieldsPerRecord = -1
	t := Table{}
	for {
		rec, err := cr.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		if len(rec) < 3 || rec[0] != "MA-L" || len(rec[1]) != 6 {
			continue
		}
		t[strings.ToUpper(rec[1])] = strings.Join(strings.Fields(rec[2]), " ")
	}
	if len(t) == 0 {
		return nil, errors.New("oui: no MA-L entry in the file")
	}
	return t, nil
}
