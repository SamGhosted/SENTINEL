// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package finding is the common representation of what GHOST engines report
// (docs/ghost/ARCHITECTURE.md §13): one Finding per weakness or observation,
// whatever the engine, so results can be compared over time and exported.
//
// Design rules:
//   - a Finding is reproducible: its ID is derived from its content (engine,
//     technique, target, rule and a stable key chosen by the adapter), never
//     from a clock, a request ID or a counter. The same input gives the same
//     bytes (sorted lists, no map in the encoding);
//   - a Finding carries no sensitive data: the proof is a reference to the
//     engine's report (identified by the SHA-256 the ledger holds) and the
//     SHA-256 of the supporting excerpt, not the excerpt itself;
//   - the package has no clock and no network access. The observation time
//     comes from the report, which the engine stamped with the injected clock;
//   - decoding fails closed: an unknown field, value or format is an error.
//
// No cryptography of its own: SHA-256 from the standard library only.
package finding

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Formats of the documents.
const (
	SetFormat = "ghost.findings/v1"
	idPrefix  = "F-"
	idHexLen  = 16
)

// Severity, from the most to the least serious.
type Severity string

const (
	High   Severity = "high"
	Medium Severity = "medium"
	Low    Severity = "low"
	Info   Severity = "info"
)

func (s Severity) rank() int {
	switch s {
	case High:
		return 0
	case Medium:
		return 1
	case Low:
		return 2
	case Info:
		return 3
	}
	return 4
}

// Valid reports whether s is a known severity.
func (s Severity) Valid() bool { return s.rank() < 4 }

// Confidence follows architecture §13.
type Confidence string

const (
	Confirmed   Confidence = "confirmed"   // shown by a test or by the data itself
	Probable    Confidence = "probable"    // deduced from a known configuration
	Theoretical Confidence = "theoretical" // possible, not verified
)

// Valid reports whether c is a known confidence level.
func (c Confidence) Valid() bool { return c == Confirmed || c == Probable || c == Theoretical }

// Evidence is the reproducible proof of a finding, without the data itself.
type Evidence struct {
	// Ref locates the proof: "sha256:<report digest>#<JSON pointer>". The
	// report digest is the one the ledger holds as evidence_sha256, so the
	// proof can be fetched from the evidence store and checked.
	Ref string `json:"ref"`
	// SHA256 is the digest of the supporting excerpt, hex encoded.
	SHA256 string `json:"sha256"`
}

// Finding is one result, engine-independent.
type Finding struct {
	ID         string     `json:"id"`
	Engine     string     `json:"engine"`
	Technique  string     `json:"technique"`
	Target     string     `json:"target"`
	Rule       string     `json:"rule"`
	Title      string     `json:"title"`
	Severity   Severity   `json:"severity"`
	Confidence Confidence `json:"confidence"`
	Evidence   Evidence   `json:"evidence"`
	// ObservedAt is the report's reference time (RFC 3339, UTC).
	ObservedAt string `json:"observed_at"`
}

// Draft is what an adapter provides; New completes it with the ID.
type Draft struct {
	Engine, Technique, Target, Rule, Title string
	Severity                               Severity
	Confidence                             Confidence
	// Key makes the identity stable across runs: it must distinguish two
	// findings of the same rule on the same target (for example the
	// certificate concerned) but not change when the weakness stays the
	// same (no counters of days, no timestamps). It is hashed into the ID
	// and never stored.
	Key        string
	EvidenceOf Evidence
	ObservedAt string
}

// DeriveID is the stable identifier of a finding.
func DeriveID(engine, technique, target, rule, key string) string {
	h := sha256.New()
	for _, p := range []string{"ghost.finding.v1", engine, technique, target, rule, key} {
		fmt.Fprintf(h, "%d:%s", len(p), p) // length-prefixed: no ambiguity between fields
	}
	return idPrefix + hex.EncodeToString(h.Sum(nil))[:idHexLen]
}

// New builds a finding from a draft and checks it.
func New(d Draft) (Finding, error) {
	f := Finding{
		ID:     DeriveID(d.Engine, d.Technique, d.Target, d.Rule, d.Key),
		Engine: d.Engine, Technique: d.Technique, Target: d.Target, Rule: d.Rule, Title: d.Title,
		Severity: d.Severity, Confidence: d.Confidence, Evidence: d.EvidenceOf, ObservedAt: d.ObservedAt,
	}
	return f, f.Validate()
}

// Bounds and character sets of the text fields. A set is exported to tools
// (code scanning, tickets) that render text: what a finding may carry is
// therefore restricted to what the engines really produce, so a set read
// from a file cannot smuggle markup, control or invisible characters, a
// formula or an unbounded string into them.
const (
	MaxTitleBytes  = 200
	MaxTargetBytes = 512
	MaxTargets     = 1024
)

var (
	// engine and technique names: lower case, as in the engines' catalogs.
	nameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	// rule identifiers: "HDR-HSTS-MISSING", "CBOM-TLS-NO13"…
	ruleRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	// evidence references: sha256:<report digest>#<JSON pointer of
	// plain tokens>.
	refRe = regexp.MustCompile(`^sha256:[0-9a-f]{64}#(/[A-Za-z0-9_]{1,64}){1,8}$`)
	// tool versions written in SARIF.
	versionRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+_-]{0,63}$`)
)

// validTarget accepts asset identifiers as the engines write them: names,
// addresses, "host@address:port", "address:port/tcp", "[v6]:port", ranges,
// "published/name", "*.name". Printable ASCII only (internationalized names
// go in their A-label form), no space, nothing a renderer reads as markup or
// a spreadsheet as a formula.
func validTarget(t string) bool {
	if t == "" || len(t) > MaxTargetBytes {
		return false
	}
	if c := t[0]; !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '[' || c == '*') {
		return false
	}
	for i := 0; i < len(t); i++ {
		c := t[i]
		if c <= ' ' || c >= 0x7f || strings.IndexByte("<>\"'`|{}()\\^$!;,", c) >= 0 {
			return false
		}
	}
	return true
}

// validTitle accepts a short sentence: valid UTF-8, starting with a letter
// or a digit, single ASCII spaces as the only white space, no control or
// formatting character (bidirectional overrides, zero-width…), no markup.
func validTitle(s string) bool {
	if s == "" || len(s) > MaxTitleBytes || !utf8.ValidString(s) {
		return false
	}
	if r, _ := utf8.DecodeRuneInString(s); !unicode.IsLetter(r) && !unicode.IsDigit(r) {
		return false
	}
	for _, r := range s {
		switch {
		case r == ' ':
		case unicode.IsSpace(r), unicode.IsControl(r),
			unicode.In(r, unicode.Cf, unicode.Co, unicode.Cs, unicode.Zl, unicode.Zp),
			r == utf8.RuneError, r >= 0xfdd0 && r <= 0xfdef, r&0xfffe == 0xfffe:
			return false
		case strings.ContainsRune("<>[]{}|`\\$", r):
			return false
		}
	}
	return true
}

// validTime accepts the canonical form only (RFC 3339, UTC, whole seconds):
// the same instant has one spelling, and string order is time order.
func validTime(s string) bool {
	t, err := time.Parse(time.RFC3339, s)
	return err == nil && t.UTC().Format(time.RFC3339) == s
}

// Validate checks the shape of a finding.
func (f Finding) Validate() error {
	switch {
	case !validID(f.ID):
		return fmt.Errorf("finding: bad id %q", clip(f.ID))
	case f.Engine == "" || f.Technique == "" || f.Target == "" || f.Rule == "" || f.Title == "":
		return fmt.Errorf("finding %s: engine, technique, target, rule and title are required", f.ID)
	case !nameRe.MatchString(f.Engine) || !nameRe.MatchString(f.Technique):
		return fmt.Errorf("finding %s: engine or technique is not a plain name", f.ID)
	case !ruleRe.MatchString(f.Rule):
		return fmt.Errorf("finding %s: rule is not a plain identifier", f.ID)
	case !validTarget(f.Target):
		return fmt.Errorf("finding %s: target %q is not an asset identifier (printable ASCII, at most %d bytes, no markup)", f.ID, clip(f.Target), MaxTargetBytes)
	case !validTitle(f.Title):
		return fmt.Errorf("finding %s: title is not plain text of at most %d bytes", f.ID, MaxTitleBytes)
	case !f.Severity.Valid():
		return fmt.Errorf("finding %s: unknown severity %q", f.ID, clip(string(f.Severity)))
	case !f.Confidence.Valid():
		return fmt.Errorf("finding %s: unknown confidence %q", f.ID, clip(string(f.Confidence)))
	case !validHex(f.Evidence.SHA256, 64) || !refRe.MatchString(f.Evidence.Ref):
		return fmt.Errorf("finding %s: evidence needs a reference sha256:<digest>#<pointer> and a SHA-256", f.ID)
	case !validTime(f.ObservedAt):
		return fmt.Errorf("finding %s: observed_at is not RFC 3339 UTC (2006-01-02T15:04:05Z)", f.ID)
	}
	return nil
}

func validID(id string) bool {
	return strings.HasPrefix(id, idPrefix) && validHex(id[len(idPrefix):], idHexLen)
}

func validHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// clip shortens a value quoted in an error, keeping valid UTF-8 (%q
// escapes the rest).
func clip(s string) string {
	if len(s) > 40 {
		return strings.ToValidUTF8(s[:40], "") + "…"
	}
	return s
}

// Digest hashes an excerpt for Evidence.SHA256.
func Digest(excerpt string) string {
	sum := sha256.Sum256([]byte(excerpt))
	return hex.EncodeToString(sum[:])
}

// Ref builds an Evidence.Ref.
func Ref(reportSHA256, pointer string) string { return "sha256:" + reportSHA256 + "#" + pointer }

// Sort orders findings canonically: severity, target, rule, then ID.
func Sort(fs []Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		a, b := fs[i], fs[j]
		if ra, rb := a.Severity.rank(), b.Severity.rank(); ra != rb {
			return ra < rb
		}
		if a.Target != b.Target {
			return a.Target < b.Target
		}
		if a.Rule != b.Rule {
			return a.Rule < b.Rule
		}
		return a.ID < b.ID
	})
}

// Batch is what an adapter returns: the findings of one report and whether
// the report covered everything it was asked to. An incomplete report (a
// sweep cut short, an endpoint not probed) cannot show that a weakness is
// gone, so a comparison never reports a disappearance on its strength.
type Batch struct {
	Findings []Finding
	Complete bool
}

// Source says what a set of findings is about. Two sets are comparable when
// their Scope is the same; Basis tells whether they answer the very same
// demand.
type Source struct {
	Engine    string   `json:"engine"`
	Technique string   `json:"technique"`
	Targets   []string `json:"targets"`
	// Basis is the SHA-256 of the demand without its identity or time
	// (engine, technique, level, targets, parameters): replaying the same
	// demand gives the same basis.
	Basis string `json:"basis"`
}

// scope is the part of Source that must match for a comparison.
func (s Source) scope() string {
	return s.Engine + "\x00" + s.Technique + "\x00" + strings.Join(s.Targets, "\x00")
}

// Set is a list of findings with its source: the unit that is exported and
// compared.
type Set struct {
	Format string `json:"format"`
	Source Source `json:"source"`
	// GeneratedAt is the latest observation time of the set ("" when empty).
	GeneratedAt string `json:"generated_at"`
	// Complete is false when the report did not cover everything asked.
	Complete bool      `json:"complete"`
	Findings []Finding `json:"findings"`
}

// NewSet validates, de-duplicates (same ID: the first in canonical order
// wins) and sorts the findings. It copies its input.
func NewSet(src Source, b Batch) (Set, error) {
	fs := b.Findings
	src.Targets = append([]string{}, src.Targets...)
	sort.Strings(src.Targets)
	if src.Engine == "" || src.Technique == "" || len(src.Targets) == 0 || !validHex(src.Basis, 64) {
		return Set{}, errors.New("finding: source needs engine, technique, targets and a basis digest")
	}
	if !nameRe.MatchString(src.Engine) || !nameRe.MatchString(src.Technique) || len(src.Targets) > MaxTargets {
		return Set{}, errors.New("finding: source engine, technique or targets are not valid")
	}
	for i, t := range src.Targets {
		if !validTarget(t) {
			return Set{}, fmt.Errorf("finding: source target %q is not an asset identifier", clip(t))
		}
		if i > 0 && src.Targets[i-1] == t {
			return Set{}, fmt.Errorf("finding: source target %q is listed twice", clip(t))
		}
	}
	in := append([]Finding(nil), fs...)
	Sort(in)
	out := make([]Finding, 0, len(in))
	seen := map[string]bool{}
	latest := ""
	for _, f := range in {
		if err := f.Validate(); err != nil {
			return Set{}, err
		}
		// A set answers one demand: a finding of another engine or
		// technique would make a comparison by scope mix two demands.
		if f.Engine != src.Engine || f.Technique != src.Technique {
			return Set{}, fmt.Errorf("finding %s: engine/technique %s/%s is not the set's %s/%s", f.ID, f.Engine, f.Technique, src.Engine, src.Technique)
		}
		if seen[f.ID] {
			continue
		}
		seen[f.ID] = true
		out = append(out, f)
		if f.ObservedAt > latest {
			latest = f.ObservedAt
		}
	}
	return Set{Format: SetFormat, Source: src, GeneratedAt: latest, Complete: b.Complete, Findings: out}, nil
}

// Marshal is the canonical encoding: indented JSON, struct order, a final
// newline. The same set always gives the same bytes.
func (s Set) Marshal() ([]byte, error) {
	if s.Findings == nil {
		s.Findings = []Finding{}
	}
	if s.Source.Targets == nil {
		s.Source.Targets = []string{}
	}
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// MaxSetBytes bounds what ParseSet accepts.
const MaxSetBytes = 8 << 20

// ParseSet decodes and re-validates a set. Unknown fields, an unknown format,
// an invalid finding, a duplicate ID or an order that is not canonical are
// errors: a file that was edited by hand is not silently accepted.
func ParseSet(raw []byte) (Set, error) {
	if len(raw) > MaxSetBytes {
		return Set{}, fmt.Errorf("finding: set larger than %d bytes", MaxSetBytes)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var s Set
	if err := dec.Decode(&s); err != nil {
		return Set{}, fmt.Errorf("finding: %w", err)
	}
	if dec.More() {
		return Set{}, errors.New("finding: trailing data after the set")
	}
	return s.canonical()
}

// canonical returns the set re-built by NewSet when s is already in that
// form, and an error otherwise. ParseSet, Compare and SARIF use it, so a Set
// built by hand is held to the same rules as one read from a file.
func (s Set) canonical() (Set, error) {
	if s.Format != SetFormat {
		return Set{}, fmt.Errorf("finding: format %q is not %q", clip(s.Format), SetFormat)
	}
	again, err := NewSet(s.Source, Batch{Findings: s.Findings, Complete: s.Complete})
	if err != nil {
		return Set{}, err
	}
	if len(again.Findings) != len(s.Findings) {
		return Set{}, errors.New("finding: duplicate finding id")
	}
	a, _ := again.Marshal()
	b, _ := s.Marshal()
	if !bytes.Equal(a, b) {
		return Set{}, errors.New("finding: set is not in canonical form (order, targets or generated_at)")
	}
	return again, nil
}
