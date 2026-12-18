// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package roe frames the controlled tests of a professional security
// assessment (docs/ghost/TESTS-CONTROLES.md): the signed audit convention
// (rules of engagement) and the gate every test step must pass before it
// starts. It contains no test technique: it only says whether a step is
// allowed, and why not.
//
// The gate refuses (fail closed) unless every condition holds:
//   - the convention is complete and signed by both the client and the firm;
//   - no emergency stop is in force;
//   - now is inside an agreed test window;
//   - the target is in scope and not excluded (an exclusion always wins);
//   - the level does not exceed the convention's maximum;
//   - the kind of action is not prohibited (some are always prohibited);
//   - the approvals match the level: L3 one auditor of the firm, L4 and L5
//     one person of the client AND one of the firm, two distinct people.
//
// It complements, and does not replace, GHOST's decision point
// (internal/policy), approvals (internal/approval) and kill switch.
package roe

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"
)

// ConventionFormat identifies a convention file.
const ConventionFormat = "ghost.convention.v1"

// Sides of the engagement.
const (
	Client = "client"
	Firm   = "firm"
)

// AlwaysProhibited are never allowed, whatever the convention says.
var AlwaysProhibited = []string{
	"denial-of-service",  // no disruption of service
	"data-destruction",   // nothing deleted
	"data-modification",  // no production data changed
	"data-exfiltration",  // no client data taken beyond the minimal proof
	"persistence",        // nothing left installed after the test
	"trace-erasure",      // no log or trace removed
	"third-party-target", // nothing outside the client's own systems
}

// Person is a signatory, approver or contact.
type Person struct {
	Name  string `json:"name"`
	Side  string `json:"side"` // client or firm
	Role  string `json:"role"`
	Phone string `json:"phone,omitempty"`
	Email string `json:"email,omitempty"`
}

// Window is an agreed period of testing.
type Window struct {
	Start time.Time `json:"start"`
	End   time.Time `json:"end"`
}

// Signature records that a person signed the convention (the signed
// document itself is kept by both parties; DocumentSHA256 ties to it).
type Signature struct {
	Person
	SignedAt time.Time `json:"signed_at"`
}

// Convention is the signed rules of engagement.
type Convention struct {
	Format            string      `json:"format"`
	Reference         string      `json:"reference"`
	Mandate           string      `json:"mandate"` // GHOST mandate implementing it
	Client            string      `json:"client"`
	Firm              string      `json:"firm"`
	DocumentSHA256    string      `json:"document_sha256"` // the signed PDF
	Scope             []string    `json:"scope"`           // host, *.domain, CIDR, IP
	Exclusions        []string    `json:"exclusions"`
	MaxLevel          int         `json:"max_level"` // 1..5, as GHOST levels
	Windows           []Window    `json:"windows"`
	Prohibited        []string    `json:"prohibited"`
	SocialEngineering bool        `json:"social_engineering"` // only if explicitly agreed
	MaxRate           int         `json:"max_requests_per_second"`
	EmergencyContacts []Person    `json:"emergency_contacts"`
	Signatures        []Signature `json:"signatures"`
}

// Parse decodes a convention (unknown fields refused).
func Parse(raw []byte) (Convention, error) {
	var c Convention
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return Convention{}, fmt.Errorf("roe: not a convention: %w", err)
	}
	return c, nil
}

// Problems lists what makes the convention unusable; empty means valid.
func (c Convention) Problems() []string {
	var p []string
	add := func(f string, a ...any) { p = append(p, fmt.Sprintf(f, a...)) }
	if c.Format != ConventionFormat {
		add("format must be %s", ConventionFormat)
	}
	if c.Reference == "" || c.Mandate == "" || c.Client == "" || c.Firm == "" {
		add("reference, mandate, client and firm are required")
	}
	if len(c.DocumentSHA256) != 64 {
		add("document_sha256 must be the SHA-256 of the signed convention")
	}
	if len(c.Scope) == 0 {
		add("empty scope")
	}
	for _, s := range append(append([]string{}, c.Scope...), c.Exclusions...) {
		if !validEntry(s) {
			add("scope entry %q is not a host, *.domain, IP or CIDR", s)
		}
	}
	if c.MaxLevel < 1 || c.MaxLevel > 5 {
		add("max_level must be 1 to 5")
	}
	if c.MaxRate <= 0 {
		add("max_requests_per_second must be set")
	}
	if len(c.Windows) == 0 {
		add("no test window")
	}
	for i, w := range c.Windows {
		if !w.End.After(w.Start) {
			add("window %d ends before it starts", i)
		}
	}
	sides := map[string]bool{}
	for _, e := range c.EmergencyContacts {
		if e.Name == "" || e.Phone == "" {
			add("an emergency contact needs a name and a phone")
		}
		sides[e.Side] = true
	}
	if !sides[Client] || !sides[Firm] {
		add("emergency contacts are needed on both sides (client and firm)")
	}
	signed := map[string]bool{}
	for _, s := range c.Signatures {
		if s.Name != "" && !s.SignedAt.IsZero() {
			signed[s.Side] = true
		}
	}
	if !signed[Client] || !signed[Firm] {
		add("the convention must be signed by the client and by the firm")
	}
	for _, a := range AlwaysProhibited {
		if !contains(c.Prohibited, a) {
			add("prohibited must list %q", a)
		}
	}
	return p
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if strings.EqualFold(strings.TrimSpace(x), s) {
			return true
		}
	}
	return false
}

func validEntry(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" {
		return false
	}
	if _, err := netip.ParsePrefix(s); err == nil {
		return true
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return true
	}
	h := strings.TrimPrefix(s, "*.")
	if !strings.Contains(h, ".") || len(h) > 253 {
		return false
	}
	for _, r := range h {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '.') {
			return false
		}
	}
	return true
}

// matches reports whether target (host or IP) matches a scope entry.
func matches(entry, target string) bool {
	entry, target = strings.ToLower(strings.TrimSpace(entry)), strings.ToLower(strings.TrimSuffix(strings.TrimSpace(target), "."))
	if a, err := netip.ParseAddr(target); err == nil {
		if p, err := netip.ParsePrefix(entry); err == nil {
			return p.Contains(a)
		}
		if e, err := netip.ParseAddr(entry); err == nil {
			return e == a
		}
		return false
	}
	if strings.HasPrefix(entry, "*.") {
		return strings.HasSuffix(target, entry[1:]) && len(target) > len(entry)-1
	}
	return entry == target
}

// Approval is a person's go for one step.
type Approval struct {
	Name string    `json:"name"`
	Side string    `json:"side"`
	At   time.Time `json:"at"`
}

// Step is what an auditor is about to do.
type Step struct {
	Target    string     `json:"target"`
	Level     int        `json:"level"`
	Kind      string     `json:"kind"` // e.g. "web-application-review", "known-weakness-check"
	Approvals []Approval `json:"approvals"`
}

// Decision is the gate's answer.
type Decision struct {
	Allowed bool     `json:"allowed"`
	Reasons []string `json:"reasons"` // why not (empty when allowed)
}

// Gate decides whether a step may start now. stopped says whether an
// emergency stop is in force (the caller checks GHOST's kill switch or the
// stop file).
func Gate(c Convention, s Step, now time.Time, stopped bool) Decision {
	var r []string
	if p := c.Problems(); len(p) > 0 {
		r = append(r, "convention invalid: "+strings.Join(p, "; "))
	}
	if stopped {
		r = append(r, "emergency stop in force")
	}
	in := false
	for _, w := range c.Windows {
		if !now.Before(w.Start) && now.Before(w.End) {
			in = true
		}
	}
	if !in {
		r = append(r, "outside every agreed test window")
	}
	scoped := false
	for _, e := range c.Scope {
		if matches(e, s.Target) {
			scoped = true
		}
	}
	if !scoped {
		r = append(r, "target not in scope")
	}
	for _, e := range c.Exclusions {
		if matches(e, s.Target) {
			r = append(r, "target explicitly excluded")
		}
	}
	if s.Level < 1 || s.Level > 5 {
		r = append(r, "unknown level")
	} else if s.Level > c.MaxLevel {
		r = append(r, fmt.Sprintf("level L%d above the agreed maximum L%d", s.Level, c.MaxLevel))
	}
	if s.Kind == "" {
		r = append(r, "the kind of step is not stated")
	}
	if contains(AlwaysProhibited, s.Kind) || contains(c.Prohibited, s.Kind) {
		r = append(r, "kind "+s.Kind+" is prohibited")
	}
	if s.Kind == "social-engineering" && !c.SocialEngineering {
		r = append(r, "social engineering not agreed in the convention")
	}
	r = append(r, approvalProblems(c, s, now)...)
	sort.Strings(r)
	return Decision{Allowed: len(r) == 0, Reasons: r}
}

// approvalProblems checks the approvals the level needs. An approval counts
// only if it is recent (same window), given after the convention was signed
// and by a distinct named person.
func approvalProblems(c Convention, s Step, now time.Time) []string {
	need := map[string]bool{}
	switch {
	case s.Level >= 4:
		need[Client], need[Firm] = true, true
	case s.Level == 3:
		need[Firm] = true
	}
	var signedAt time.Time
	for _, sg := range c.Signatures {
		if sg.SignedAt.After(signedAt) {
			signedAt = sg.SignedAt
		}
	}
	got := map[string]bool{}
	names := map[string]bool{}
	for _, a := range s.Approvals {
		n := strings.ToLower(strings.TrimSpace(a.Name))
		if n == "" || names[n] || a.At.Before(signedAt) || a.At.After(now) || now.Sub(a.At) > 12*time.Hour {
			continue
		}
		names[n] = true
		got[a.Side] = true
	}
	var r []string
	for side := range need {
		if !got[side] {
			r = append(r, fmt.Sprintf("L%d needs a recent approval from the %s side", s.Level, side))
		}
	}
	return r
}
