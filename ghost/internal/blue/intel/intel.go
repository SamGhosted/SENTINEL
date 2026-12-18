// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package intel reads threat intelligence indicator lists for the blue
// module's detection (palier D3) and answers, for every event, whether one
// of its fields is a listed indicator.
//
// A list is a file chosen by the instance administrator, in one of two
// formats:
//   - "lines": one indicator per line (an address, an address range, a
//     domain or a SHA-256 digest; the type is recognised), "#" comments,
//     anything after the first comma or space ignored (CSV exports);
//   - "stix": a STIX 2.1 bundle; the indicators whose pattern compares an
//     address, a domain or a SHA-256 file digest are read, the others are
//     counted as unsupported (never guessed). Revoked or expired
//     indicators are skipped.
//
// The files are untrusted input: size, number of indicators and line
// length are bounded; an unreadable entry is counted, not fatal; an
// address range wider than /8 (IPv4) or /32 (IPv6) is refused (it would
// match a large part of the network: a mistake or a way to drown the
// analysts). Nothing in a list is ever executed or used to build a path.
//
// Matching is exact for addresses and digests, by containment for ranges,
// and for domains on the domain itself and its subdomains (a listed
// "bad.example" matches "a.bad.example").
package intel

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/detect"
)

// Bounds of a list.
const (
	MaxFileBytes  = 64 << 20
	MaxIndicators = 1_000_000
	maxLineBytes  = 4096
	maxPatternLen = 64 << 10
)

// Formats of a list file.
const (
	FormatLines = "lines"
	FormatSTIX  = "stix"
)

// Stats describe a loaded list (journaled).
type Stats struct {
	List        string `json:"list"`
	Digest      string `json:"digest"` // SHA-256 of the file
	Addresses   int    `json:"addresses"`
	Ranges      int    `json:"ranges"`
	Domains     int    `json:"domains"`
	Hashes      int    `json:"hashes"`
	Rejected    int    `json:"rejected"`    // unreadable entries
	Unsupported int    `json:"unsupported"` // STIX indicators of another kind
	Expired     int    `json:"expired"`     // STIX indicators revoked or past valid_until
}

// Indicators is the number of indicators kept.
func (s Stats) Indicators() int { return s.Addresses + s.Ranges + s.Domains + s.Hashes }

// List is one loaded indicator list. It is immutable once loaded.
type List struct {
	stats    Stats
	addrs    map[netip.Addr]struct{}
	prefixes map[netip.Prefix]struct{}
	bits4    []int // prefix lengths present, IPv4
	bits6    []int // IPv6
	domains  map[string]struct{}
	hashes   map[string]struct{}
}

// Stats returns the list's statistics.
func (l *List) Stats() Stats { return l.stats }

// ErrTooLarge reports a list beyond the bounds.
var ErrTooLarge = errors.New("intel: list too large")

// Parse reads a list. now decides which STIX indicators have expired.
func Parse(id, format string, r io.Reader, now time.Time) (*List, error) {
	l := &List{stats: Stats{List: id}, addrs: map[netip.Addr]struct{}{}, prefixes: map[netip.Prefix]struct{}{},
		domains: map[string]struct{}{}, hashes: map[string]struct{}{}}
	h := sha256.New()
	lr := &io.LimitedReader{R: r, N: MaxFileBytes + 1}
	tee := io.TeeReader(lr, h)
	var err error
	switch format {
	case FormatLines:
		err = l.parseLines(tee)
	case FormatSTIX:
		err = l.parseSTIX(tee, now)
	default:
		return nil, fmt.Errorf("intel: unknown format %q", format)
	}
	if lr.N <= 0 {
		return nil, fmt.Errorf("%w: more than %d bytes", ErrTooLarge, MaxFileBytes)
	}
	if err != nil {
		return nil, err
	}
	// Read what a STIX decoder left (trailing spaces) so the digest covers
	// the whole file.
	if _, err := io.Copy(io.Discard, tee); err != nil {
		return nil, err
	}
	if lr.N <= 0 {
		return nil, fmt.Errorf("%w: more than %d bytes", ErrTooLarge, MaxFileBytes)
	}
	l.stats.Digest = hex.EncodeToString(h.Sum(nil))
	for p := range l.prefixes {
		if p.Addr().Is4() {
			l.bits4 = append(l.bits4, p.Bits())
		} else {
			l.bits6 = append(l.bits6, p.Bits())
		}
	}
	l.bits4, l.bits6 = uniq(l.bits4), uniq(l.bits6)
	return l, nil
}

func uniq(b []int) []int {
	sort.Ints(b)
	out := b[:0]
	for i, v := range b {
		if i == 0 || v != b[i-1] {
			out = append(out, v)
		}
	}
	return out
}

func (l *List) parseLines(r io.Reader) error {
	br := bufio.NewReaderSize(r, maxLineBytes)
	for {
		line, err := br.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) { // a line too long: skipped, counted
			l.stats.Rejected++
			for errors.Is(err, bufio.ErrBufferFull) {
				_, err = br.ReadSlice('\n')
			}
			line = nil
		}
		if len(line) > 0 {
			if aerr := l.addLine(line); aerr != nil {
				return aerr
			}
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

func (l *List) addLine(line []byte) error {
	s := strings.TrimSpace(string(line))
	if s == "" || s[0] == '#' {
		return nil
	}
	if i := strings.IndexAny(s, ", \t;"); i >= 0 {
		s = s[:i]
	}
	return l.add(s)
}

// add classifies and keeps one indicator; an unreadable one is counted.
func (l *List) add(v string) error {
	if l.stats.Indicators() >= MaxIndicators {
		return fmt.Errorf("%w: more than %d indicators", ErrTooLarge, MaxIndicators)
	}
	if a, err := netip.ParseAddr(v); err == nil {
		if a.Zone() != "" {
			l.stats.Rejected++
			return nil
		}
		a = a.Unmap()
		if _, dup := l.addrs[a]; !dup {
			l.addrs[a] = struct{}{}
			l.stats.Addresses++
		}
		return nil
	}
	if p, err := netip.ParsePrefix(v); err == nil {
		a := p.Addr()
		bits := p.Bits()
		if a.Is4In6() {
			a, bits = a.Unmap(), bits-96
		}
		if a.Zone() != "" || bits < 0 || (a.Is4() && bits < 8) || (a.Is6() && bits < 32) {
			l.stats.Rejected++
			return nil
		}
		p = netip.PrefixFrom(a, bits).Masked()
		if _, dup := l.prefixes[p]; !dup {
			l.prefixes[p] = struct{}{}
			l.stats.Ranges++
		}
		return nil
	}
	if hashRE.MatchString(v) {
		v = strings.ToLower(v)
		if _, dup := l.hashes[v]; !dup {
			l.hashes[v] = struct{}{}
			l.stats.Hashes++
		}
		return nil
	}
	if d, ok := domain(v); ok {
		if _, dup := l.domains[d]; !dup {
			l.domains[d] = struct{}{}
			l.stats.Domains++
		}
		return nil
	}
	l.stats.Rejected++
	return nil
}

var (
	hashRE  = regexp.MustCompile(`^[0-9A-Fa-f]{64}$`)
	labelRE = regexp.MustCompile(`^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$`)
)

// domain normalizes a domain indicator: lower case, no trailing dot, a
// leading "*." accepted (subdomains match anyway), at least two labels.
func domain(v string) (string, bool) {
	d := strings.TrimSuffix(strings.ToLower(strings.TrimPrefix(v, "*.")), ".")
	if len(d) > 253 {
		return "", false
	}
	labels := strings.Split(d, ".")
	if len(labels) < 2 {
		return "", false
	}
	for _, lb := range labels {
		if !labelRE.MatchString(lb) {
			return "", false
		}
	}
	// A top-level label is never all digits: "192.0.2.300" is a broken
	// address, not a domain.
	if strings.Trim(labels[len(labels)-1], "0123456789") == "" {
		return "", false
	}
	return d, true
}

// Contains reports whether the value of field f is listed.
func (l *List) Contains(f detect.Field, v string) bool {
	switch f {
	case detect.FieldSrcIP, detect.FieldDstIP, detect.FieldHost:
		a, err := netip.ParseAddr(v)
		if err != nil {
			return f == detect.FieldHost && l.containsDomain(v)
		}
		a = a.Unmap()
		if _, ok := l.addrs[a]; ok {
			return true
		}
		bits := l.bits6
		if a.Is4() {
			bits = l.bits4
		}
		for _, b := range bits {
			if p, err := a.Prefix(b); err == nil {
				if _, ok := l.prefixes[p]; ok {
					return true
				}
			}
		}
		return false
	case detect.FieldDomain:
		return l.containsDomain(v)
	case detect.FieldSHA256:
		_, ok := l.hashes[strings.ToLower(v)]
		return ok
	}
	return false
}

// containsDomain checks the domain and each of its parent domains of two
// labels or more.
func (l *List) containsDomain(v string) bool {
	d := strings.TrimSuffix(strings.ToLower(v), ".")
	if len(d) > 253 {
		return false
	}
	for {
		if _, ok := l.domains[d]; ok {
			return true
		}
		i := strings.IndexByte(d, '.')
		if i < 0 || !strings.Contains(d[i+1:], ".") {
			return false
		}
		d = d[i+1:]
	}
}

// Set is the lists in use, by identifier. It implements detect.Indicators;
// a Set is immutable (a reload builds a new one).
type Set map[string]*List

// Contains implements detect.Indicators.
func (s Set) Contains(list string, f detect.Field, v string) bool {
	l, ok := s[list]
	return ok && l.Contains(f, v)
}

// STIX ----------------------------------------------------------------------

type stixObject struct {
	Type        string `json:"type"`
	Pattern     string `json:"pattern"`
	PatternType string `json:"pattern_type"`
	ValidUntil  string `json:"valid_until"`
	Revoked     bool   `json:"revoked"`
}

// parseSTIX streams the objects of a bundle: one object in memory at once.
func (l *List) parseSTIX(r io.Reader, now time.Time) error {
	dec := json.NewDecoder(r)
	bad := errors.New("intel: not a STIX bundle")
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return bad
	}
	seenObjects := false
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return bad
		}
		key, _ := t.(string)
		if key != "objects" {
			var skip json.RawMessage
			if err := dec.Decode(&skip); err != nil {
				return bad
			}
			continue
		}
		if seenObjects {
			return bad
		}
		seenObjects = true
		if t, err := dec.Token(); err != nil || t != json.Delim('[') {
			return bad
		}
		for dec.More() {
			var o stixObject
			if err := dec.Decode(&o); err != nil {
				return bad
			}
			if err := l.addSTIX(o, now); err != nil {
				return err
			}
		}
		if _, err := dec.Token(); err != nil {
			return bad
		}
	}
	if t, err := dec.Token(); err != nil || t != json.Delim('}') || !seenObjects {
		return bad
	}
	return nil
}

func (l *List) addSTIX(o stixObject, now time.Time) error {
	if o.Type != "indicator" {
		return nil
	}
	if o.Revoked {
		l.stats.Expired++
		return nil
	}
	if o.ValidUntil != "" {
		vu, err := time.Parse(time.RFC3339Nano, o.ValidUntil)
		if err != nil {
			l.stats.Rejected++
			return nil
		}
		if !vu.After(now) {
			l.stats.Expired++
			return nil
		}
	}
	if (o.PatternType != "" && o.PatternType != "stix") || len(o.Pattern) > maxPatternLen {
		l.stats.Unsupported++
		return nil
	}
	values, ok := stixValues(o.Pattern)
	if !ok {
		l.stats.Unsupported++
		return nil
	}
	before := l.stats.Rejected
	for _, v := range values {
		if err := l.add(v); err != nil {
			return err
		}
	}
	if l.stats.Rejected > before {
		// One unreadable value spoils the indicator's count only.
		l.stats.Rejected = before + 1
	}
	return nil
}

// stixPaths are the object paths GHOST compares.
var stixPaths = map[string]bool{
	"ipv4-addr:value": true, "ipv6-addr:value": true, "domain-name:value": true,
	"file:hashes.'SHA-256'": true, "file:hashes.SHA256": true, "file:hashes.'SHA256'": true,
}

// stixValues reads a pattern made of "[path = 'value']" comparisons joined
// by OR; anything else (AND, other operators or paths, qualifiers) is not
// supported.
func stixValues(p string) ([]string, bool) {
	var out []string
	s := strings.TrimSpace(p)
	for {
		if !strings.HasPrefix(s, "[") {
			return nil, false
		}
		s = strings.TrimLeft(s[1:], " \t")
		eq := strings.IndexByte(s, '=')
		if eq < 0 {
			return nil, false
		}
		path := strings.TrimSpace(s[:eq])
		if !stixPaths[path] {
			return nil, false
		}
		s = strings.TrimLeft(s[eq+1:], " \t")
		if !strings.HasPrefix(s, "'") {
			return nil, false
		}
		var val bytes.Buffer
		i := 1
		for ; i < len(s); i++ {
			c := s[i]
			if c == '\\' && i+1 < len(s) {
				i++
				val.WriteByte(s[i])
				continue
			}
			if c == '\'' {
				break
			}
			val.WriteByte(c)
		}
		if i >= len(s) {
			return nil, false
		}
		s = strings.TrimLeft(s[i+1:], " \t")
		if !strings.HasPrefix(s, "]") {
			return nil, false
		}
		out = append(out, val.String())
		s = strings.TrimSpace(s[1:])
		if s == "" {
			return out, true
		}
		if !strings.HasPrefix(s, "OR ") && !strings.HasPrefix(s, "OR\t") {
			return nil, false
		}
		s = strings.TrimSpace(s[2:])
	}
}
