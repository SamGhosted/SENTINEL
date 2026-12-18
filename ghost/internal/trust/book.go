// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package trust

import (
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"crypto/x509"
)

// B29: the certificate inventory over time. A certificate is known by its
// SHA-256 fingerprint and found at locations (endpoints host:port, files
// file:/path); the book keeps who owns it, where it is used (its
// dependencies: everything that breaks when it expires) and the proof of
// each renewal (the location now serves a newer certificate).

// Bounds of a file scan.
const (
	maxScanFiles = 10000
	maxCertFile  = 1 << 20
)

// ScanFiles reads the PEM certificates under dir (.pem, .crt, .cer),
// without following symbolic links. Private keys are never read: a block
// that is not a CERTIFICATE is skipped.
func ScanFiles(dir string) ([]CertInfo, error) {
	var out []CertInfo
	n := 0
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	err = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil // unreadable directory: skipped
		}
		if d.IsDir() || d.Type()&fs.ModeSymlink != 0 {
			return nil
		}
		switch strings.ToLower(filepath.Ext(path)) {
		case ".pem", ".crt", ".cer":
		default:
			return nil
		}
		if n++; n > maxScanFiles {
			return errors.New("trust: too many certificate files")
		}
		if info, err := d.Info(); err != nil || info.Size() > maxCertFile {
			return nil
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return nil
		}
		raw, err := root.ReadFile(rel) // confined to dir: no symbolic link escapes it
		if err != nil {
			return nil
		}
		for i := 0; ; i++ {
			var b *pem.Block
			b, raw = pem.Decode(raw)
			if b == nil {
				break
			}
			if b.Type != "CERTIFICATE" {
				continue
			}
			c, err := x509.ParseCertificate(b.Bytes)
			if err != nil {
				continue
			}
			ci := Describe(c)
			ci.Endpoint = "file:" + path
			if i > 0 {
				ci.Endpoint += fmt.Sprintf("#%d", i)
			}
			ci.ChainOK, ci.NameOK = true, true // not served: chain and name are judged where it is used
			out = append(out, ci)
		}
		return nil
	})
	return out, err
}

// CertEntry is one certificate of the book.
type CertEntry struct {
	CertInfo
	Locations []string  `json:"locations"`
	Owner     string    `json:"owner,omitempty"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
}

// Renewal is the proof that a location moved to a newer certificate.
type Renewal struct {
	Location    string    `json:"location"`
	Old         string    `json:"old_sha256"`
	New         string    `json:"new_sha256"`
	OldNotAfter time.Time `json:"old_not_after"`
	NewNotAfter time.Time `json:"new_not_after"`
	At          time.Time `json:"at"`
}

// Book is the inventory kept between scans (a JSON file).
type Book struct {
	Format   string                `json:"format"`
	Certs    map[string]*CertEntry `json:"certs"`    // by fingerprint
	At       map[string]string     `json:"at"`       // location -> fingerprint
	Owners   map[string]string     `json:"owners"`   // name suffix or location prefix -> owner
	Renewals []Renewal             `json:"renewals"` // most recent last, at most 1000
}

// BookFormat names the book's format.
const BookFormat = "ghost.certbook.v1"

// OpenBook reads a book, or starts an empty one when path does not exist.
func OpenBook(path string) (*Book, error) {
	b := &Book{Format: BookFormat, Certs: map[string]*CertEntry{}, At: map[string]string{}, Owners: map[string]string{}}
	raw, err := os.ReadFile(path) // #nosec G304 -- file named by the operator
	if errors.Is(err, os.ErrNotExist) {
		return b, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(raw, b); err != nil || b.Format != BookFormat {
		return nil, errors.New("trust: not a certificate book")
	}
	if b.Certs == nil {
		b.Certs = map[string]*CertEntry{}
	}
	if b.At == nil {
		b.At = map[string]string{}
	}
	if b.Owners == nil {
		b.Owners = map[string]string{}
	}
	return b, nil
}

// Save writes the book atomically.
func (b *Book) Save(path string) error {
	raw, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// owner finds the owner of a certificate: the longest rule matching one of
// its names (suffix) or its location (prefix).
func (b *Book) owner(ci CertInfo, loc string) string {
	best, who := -1, ""
	for k, o := range b.Owners {
		match := strings.HasPrefix(loc, k)
		for _, n := range ci.Names {
			if n == k || strings.HasSuffix(n, "."+strings.TrimPrefix(k, ".")) {
				match = true
			}
		}
		if match && len(k) > best {
			best, who = len(k), o
		}
	}
	return who
}

// Update records a scan. Locations not in the scan keep their last
// certificate (a scan may cover only part of the estate). It returns the
// renewals seen.
func (b *Book) Update(scan []CertInfo, now time.Time) []Renewal {
	var out []Renewal
	for _, ci := range scan {
		if ci.Error != "" || ci.Fingerprint == "" {
			continue
		}
		loc := ci.Endpoint
		e, ok := b.Certs[ci.Fingerprint]
		if !ok {
			e = &CertEntry{CertInfo: ci, FirstSeen: now.UTC()}
			b.Certs[ci.Fingerprint] = e
		}
		e.CertInfo.Endpoint = ""
		e.LastSeen = now.UTC()
		if o := b.owner(ci, loc); o != "" {
			e.Owner = o
		}
		if prev, ok := b.At[loc]; ok && prev != ci.Fingerprint {
			if old, ok := b.Certs[prev]; ok {
				old.Locations = remove(old.Locations, loc)
				if ci.NotAfter.After(old.NotAfter) {
					out = append(out, Renewal{Location: loc, Old: prev, New: ci.Fingerprint, OldNotAfter: old.NotAfter, NewNotAfter: ci.NotAfter, At: now.UTC()})
				}
			}
		}
		b.At[loc] = ci.Fingerprint
		if !contains(e.Locations, loc) {
			e.Locations = append(e.Locations, loc)
			sort.Strings(e.Locations)
		}
	}
	b.Renewals = append(b.Renewals, out...)
	if len(b.Renewals) > 1000 {
		b.Renewals = b.Renewals[len(b.Renewals)-1000:]
	}
	return out
}

// Due is a certificate needing action, with the time left to act.
type Due struct {
	Fingerprint string    `json:"sha256"`
	Subject     string    `json:"subject"`
	Owner       string    `json:"owner,omitempty"`
	NotAfter    time.Time `json:"not_after"`
	DaysLeft    int       `json:"days_left"`
	Locations   []string  `json:"locations"` // what breaks at expiry
	Issues      []Issue   `json:"issues"`
}

// Review lists the certificates in use that need action, the most urgent
// first. A certificate used at several locations is flagged (one renewal
// to deploy everywhere, one key exposed everywhere).
func (b *Book) Review(now time.Time) []Due {
	var out []Due
	for fp, e := range b.Certs {
		if len(e.Locations) == 0 {
			continue // replaced everywhere
		}
		ci := e.CertInfo
		ci.Endpoint = e.Locations[0]
		is := Assess(ci, now)
		if len(e.Locations) > 1 {
			is = append(is, Issue{"CERT-SHARED", Low, "Certificat utilisé à plusieurs endroits", fmt.Sprintf("%d emplacements", len(e.Locations)),
				"Prévoir le renouvellement sur tous les emplacements à la fois, ou émettre un certificat par service."})
		}
		if e.Owner == "" {
			is = append(is, Issue{"CERT-NO-OWNER", Low, "Certificat sans propriétaire", strings.Join(e.Locations, ", "),
				"Désigner un propriétaire (règle owners du registre) qui reçoit les alertes de renouvellement."})
		}
		if len(is) == 0 {
			continue
		}
		out = append(out, Due{Fingerprint: fp, Subject: e.Subject, Owner: e.Owner, NotAfter: e.NotAfter,
			DaysLeft: int(e.NotAfter.Sub(now).Hours() / 24), Locations: e.Locations, Issues: is})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].NotAfter.Equal(out[j].NotAfter) {
			return out[i].Fingerprint < out[j].Fingerprint
		}
		return out[i].NotAfter.Before(out[j].NotAfter)
	})
	return out
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func remove(l []string, s string) []string {
	out := l[:0]
	for _, x := range l {
		if x != s {
			out = append(out, x)
		}
	}
	return out
}
