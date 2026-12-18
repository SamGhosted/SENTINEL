// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package catalog

import (
	"fmt"
	"sort"
	"strings"

	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
)

// Framework is a recognised methodology reference.
type Framework string

const (
	FrameworkATTCK Framework = "attack" // MITRE ATT&CK, e.g. T1046, T1558.003
	FrameworkWSTG  Framework = "wstg"   // OWASP Web Security Testing Guide, e.g. WSTG-ATHN-01
	FrameworkPTES  Framework = "ptes"   // PTES phase name
)

// Domain is the area of expertise a technique belongs to.
type Domain string

const (
	DomainNetwork        Domain = "network"
	DomainInfrastructure Domain = "infrastructure"
	DomainApplication    Domain = "application"
	DomainCloud          Domain = "cloud"
	DomainIdentity       Domain = "identity"
	DomainCrypto         Domain = "crypto"
)

var domains = map[Domain]bool{
	DomainNetwork: true, DomainInfrastructure: true, DomainApplication: true,
	DomainCloud: true, DomainIdentity: true, DomainCrypto: true,
}

// ptesPhases are the accepted PTES phase names.
var ptesPhases = map[string]bool{
	"pre-engagement": true, "intelligence-gathering": true, "threat-modeling": true,
	"vulnerability-analysis": true, "exploitation": true, "post-exploitation": true, "reporting": true,
}

// Ref is one framework reference of a technique.
type Ref struct {
	Framework Framework `json:"framework"`
	ID        string    `json:"id"`
}

// Technique is one catalogue entry.
type Technique struct {
	// ID is the internal, stable, kebab-case identifier.
	ID         string      `json:"id"`
	Title      string      `json:"title"`
	Domain     Domain      `json:"domain"`
	Level      model.Level `json:"level"`
	Observable string      `json:"observable"` // the trace the technique is expected to leave
	Refs       []Ref       `json:"refs"`
	// Engine and EngineTechnique name the GHOST engine that performs this, as
	// its Name / Technique constants. Empty Engine means "not covered yet": a
	// declared gap.
	Engine          string `json:"engine,omitempty"`
	EngineTechnique string `json:"engine_technique,omitempty"`
}

// Covered reports whether a GHOST engine performs this technique today.
func (t Technique) Covered() bool { return t.Engine != "" }

// Catalog returns the built-in methodology catalogue, sorted by ID. It is a
// curated starting set: the techniques the current engines perform (covered),
// and a representative set of gaps across the domains, so the coverage map is
// an honest picture rather than a flattering one.
func Catalog() []Technique {
	c := append([]Technique(nil), builtin...)
	sort.Slice(c, func(i, j int) bool { return c[i].ID < c[j].ID })
	return c
}

// Validate checks a set of techniques: unique kebab-case IDs, known domain,
// valid level, non-empty title and observable, and well-formed references. It
// runs over the built-in catalogue in the tests, and is exported so a future
// loaded extension can be held to the same rules.
func Validate(ts []Technique) error {
	seen := map[string]bool{}
	for _, t := range ts {
		if !kebab(t.ID) {
			return fmt.Errorf("catalog: invalid id %q (kebab-case)", clip(t.ID))
		}
		if seen[t.ID] {
			return fmt.Errorf("catalog: duplicate id %q", t.ID)
		}
		seen[t.ID] = true
		if !domains[t.Domain] {
			return fmt.Errorf("catalog: %s: unknown domain %q", t.ID, clip(string(t.Domain)))
		}
		if !t.Level.Valid() {
			return fmt.Errorf("catalog: %s: invalid level %v", t.ID, t.Level)
		}
		if strings.TrimSpace(t.Title) == "" || strings.TrimSpace(t.Observable) == "" {
			return fmt.Errorf("catalog: %s: title and observable are required", t.ID)
		}
		if len(t.Refs) == 0 {
			return fmt.Errorf("catalog: %s: at least one framework reference is required", t.ID)
		}
		for _, r := range t.Refs {
			if err := validRef(r); err != nil {
				return fmt.Errorf("catalog: %s: %w", t.ID, err)
			}
		}
		if (t.Engine == "") != (t.EngineTechnique == "") {
			return fmt.Errorf("catalog: %s: engine and engine_technique must be set together", t.ID)
		}
	}
	return nil
}

func validRef(r Ref) error {
	switch r.Framework {
	case FrameworkATTCK:
		if !validAttckID(r.ID) {
			return fmt.Errorf("invalid ATT&CK id %q", clip(r.ID))
		}
	case FrameworkWSTG:
		if !validWSTG(r.ID) {
			return fmt.Errorf("invalid WSTG id %q", clip(r.ID))
		}
	case FrameworkPTES:
		if !ptesPhases[r.ID] {
			return fmt.Errorf("invalid PTES phase %q", clip(r.ID))
		}
	default:
		return fmt.Errorf("unknown framework %q", clip(string(r.Framework)))
	}
	return nil
}

// validAttckID accepts "T" + digits, optional "." + digit sub-identifier.
func validAttckID(s string) bool {
	if len(s) < 2 || len(s) > 12 || s[0] != 'T' {
		return false
	}
	main, sub, hasSub := strings.Cut(s[1:], ".")
	return allDigits(main) && (!hasSub || allDigits(sub))
}

// validWSTG accepts "WSTG-<LETTERS>-<DIGITS>", e.g. WSTG-ATHN-01.
func validWSTG(s string) bool {
	parts := strings.Split(s, "-")
	if len(parts) != 3 || parts[0] != "WSTG" {
		return false
	}
	cat, num := parts[1], parts[2]
	if len(cat) < 2 || len(cat) > 5 || !allLetters(cat) {
		return false
	}
	return len(num) >= 1 && len(num) <= 3 && allDigits(num)
}

func allDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func allLetters(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'A' && c <= 'Z') {
			return false
		}
	}
	return true
}

// kebab accepts lowercase letters, digits and single hyphens between them.
func kebab(s string) bool {
	if s == "" || len(s) > 80 || s[0] == '-' || s[len(s)-1] == '-' {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		case c == '-':
			if s[i-1] == '-' {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func clip(s string) string {
	if len(s) > 40 {
		return s[:40] + "…"
	}
	return s
}
