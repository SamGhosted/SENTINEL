// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime/debug"
	"sort"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/detect"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/hunt"
	"github.com/SamGhosted/SENTINEL/ghost/internal/catalog"
)

// attackCoverageFormat identifies the dated ATT&CK coverage report (B48).
const attackCoverageFormat = "ghost.attack.coverage.v1"

// attackCoverage is GHOST's MITRE ATT&CK coverage, Red and Blue, dated and
// tied to the GHOST build and, when checked, to the ATT&CK version it was
// verified against. It maps capabilities to techniques; it is never a score
// of protection (see Limits).
type attackCoverage struct {
	Format      string `json:"format"`
	GeneratedAt string `json:"generated_at"`
	GHOST       struct {
		Commit   string `json:"commit,omitempty"`
		Modified bool   `json:"modified,omitempty"`
	} `json:"ghost"`
	Attack struct {
		Domain   string `json:"domain"`
		Version  string `json:"version,omitempty"` // of the official bundle checked against
		Modified string `json:"modified,omitempty"`
		Checked  bool   `json:"checked"`
	} `json:"attack"`
	Blue struct {
		Techniques []attackBlue `json:"techniques"`
		Tactics    []attackTac  `json:"tactics"`
		Unmapped   []string     `json:"unmapped_rules"`
	} `json:"blue"`
	Red struct {
		Covered []attackRed `json:"covered"`
		Gaps    []attackRed `json:"gaps"`
	} `json:"red"`
	Problems []string `json:"problems"`
	Limits   []string `json:"limits"`
}

type attackBlue struct {
	ID    string   `json:"id"`
	Name  string   `json:"name,omitempty"`
	Rules []string `json:"rules"`
}

type attackTac struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Techniques int    `json:"techniques"`
}

type attackRed struct {
	ID        string `json:"id"`
	Technique string `json:"technique"`
	Level     string `json:"level"`
	Engine    string `json:"engine,omitempty"`
}

var attackLimits = []string{
	"A technique listed here has at least one GHOST detection rule (Blue) or engine (Red) mapped to it; it says nothing about how well it is detected or tested in a given environment.",
	"Blue: a rule only fires on the telemetry the client actually sends; without the source, the technique is not covered there (see the source health, A4).",
	"Measured detection quality (precision, recall, latency) is published separately, per rule and version (B16).",
	"This is not a protection score and must not be presented as one.",
}

// cmdAttackCoverage writes the dated coverage (JSON or Markdown). With
// -stix, every ATT&CK identifier GHOST uses is checked against the official
// MITRE bundle (enterprise-attack.json): unknown, revoked or deprecated
// identifiers, renamed techniques or tactics and changed tactic sets are
// problems, and the command fails.
func cmdAttackCoverage(args []string, stdout, stderr io.Writer) int {
	fs := newFlags("attack-coverage", stderr)
	stix := fs.String("stix", "", "official MITRE ATT&CK Enterprise STIX bundle (enterprise-attack.json) to check against")
	format := fs.String("format", "json", "output `format`: json or md")
	out := fs.String("out", "", "write to this `file` (default: standard output)")
	if fs.Parse(args) != nil || fs.NArg() != 0 || (*format != "json" && *format != "md") {
		return exitUsage
	}
	r := buildAttackCoverage(time.Now().UTC())
	if *stix != "" {
		raw, err := os.ReadFile(*stix) // #nosec G304 G703 -- file named by the operator on the command line
		if err != nil {
			return fail(stderr, err)
		}
		if err := checkAttack(&r, raw); err != nil {
			return fail(stderr, err)
		}
	}
	var b []byte
	if *format == "json" {
		b, _ = json.MarshalIndent(r, "", "  ")
		b = append(b, '\n')
	} else {
		b = []byte(r.markdown())
	}
	if *out == "" {
		_, _ = stdout.Write(b)
	} else if err := os.WriteFile(*out, b, 0o644); err != nil { // #nosec G306 G703 -- public report named by the operator
		return fail(stderr, err)
	}
	if len(r.Problems) > 0 {
		for _, p := range r.Problems {
			fmt.Fprintln(stderr, "problem:", p)
		}
		return fail(stderr, fmt.Errorf("%d ATT&CK mapping problem(s) against ATT&CK %s", len(r.Problems), r.Attack.Version))
	}
	return exitOK
}

func buildAttackCoverage(now time.Time) attackCoverage {
	var r attackCoverage
	r.Format, r.GeneratedAt = attackCoverageFormat, now.Format(time.RFC3339)
	r.Attack.Domain = "enterprise-attack"
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, s := range bi.Settings {
			switch s.Key {
			case "vcs.revision":
				r.GHOST.Commit = s.Value
			case "vcs.modified":
				r.GHOST.Modified = s.Value == "true"
			}
		}
	}
	cov := detect.CoverageOf(detect.Builtin())
	for _, t := range cov.Techniques {
		r.Blue.Techniques = append(r.Blue.Techniques, attackBlue{ID: t.ID, Name: t.Name, Rules: t.Rules})
	}
	for _, t := range cov.Tactics {
		r.Blue.Tactics = append(r.Blue.Tactics, attackTac{ID: string(t.ID), Name: t.Name, Techniques: len(t.Techniques)})
	}
	r.Blue.Unmapped = cov.Unmapped
	for _, t := range catalog.Catalog() {
		for _, ref := range t.Refs {
			if ref.Framework != catalog.FrameworkATTCK {
				continue
			}
			e := attackRed{ID: ref.ID, Technique: t.ID, Level: t.Level.String(), Engine: t.Engine}
			if t.Engine != "" {
				r.Red.Covered = append(r.Red.Covered, e)
			} else {
				r.Red.Gaps = append(r.Red.Gaps, e)
			}
		}
	}
	r.Problems, r.Limits = []string{}, attackLimits
	return r
}

// attackIDs lists every ATT&CK identifier GHOST uses, with where.
func attackIDs() map[string][]string {
	use := map[string][]string{}
	add := func(id, where string) { use[id] = append(use[id], where) }
	for _, t := range detect.Catalogue() {
		add(t.ID, "detect catalogue")
	}
	for _, rule := range detect.Builtin() {
		for _, id := range rule.Attack {
			add(id, "rule "+rule.ID)
		}
	}
	for _, h := range hunt.Templates() {
		for _, id := range h.Attack {
			add(id, "hunt "+h.ID)
		}
	}
	for _, t := range catalog.Catalog() {
		for _, ref := range t.Refs {
			if ref.Framework == catalog.FrameworkATTCK {
				add(ref.ID, "red "+t.ID)
			}
		}
	}
	return use
}

// checkAttack verifies GHOST's identifiers, names and tactics against the
// official bundle and records the problems; it fails only if the bundle is
// unreadable.
func checkAttack(r *attackCoverage, raw []byte) error {
	var bundle struct {
		Objects []struct {
			Type       string `json:"type"`
			Name       string `json:"name"`
			Revoked    bool   `json:"revoked"`
			Deprecated bool   `json:"x_mitre_deprecated"`
			Version    string `json:"x_mitre_version"`
			Modified   string `json:"modified"`
			Shortname  string `json:"x_mitre_shortname"`
			Refs       []struct {
				Source string `json:"source_name"`
				ID     string `json:"external_id"`
			} `json:"external_references"`
			Phases []struct {
				Chain string `json:"kill_chain_name"`
				Phase string `json:"phase_name"`
			} `json:"kill_chain_phases"`
		} `json:"objects"`
	}
	if err := json.Unmarshal(raw, &bundle); err != nil {
		return errors.New("unreadable ATT&CK STIX bundle")
	}
	type tech struct {
		name           string
		gone           string
		tactics        []string
		shortTactics   []string
		isSubtechnique bool
	}
	techs, tacByShort, tacName := map[string]tech{}, map[string]string{}, map[string]string{}
	for _, o := range bundle.Objects {
		ext := ""
		for _, ref := range o.Refs {
			if ref.Source == "mitre-attack" {
				ext = ref.ID
			}
		}
		switch o.Type {
		case "x-mitre-collection":
			r.Attack.Version, r.Attack.Modified = o.Version, o.Modified
		case "x-mitre-tactic":
			tacByShort[o.Shortname], tacName[ext] = ext, o.Name
		case "attack-pattern":
			t := tech{name: o.Name, isSubtechnique: strings.Contains(ext, ".")}
			if o.Revoked {
				t.gone = "revoked"
			} else if o.Deprecated {
				t.gone = "deprecated"
			}
			for _, p := range o.Phases {
				if p.Chain == "mitre-attack" {
					t.shortTactics = append(t.shortTactics, p.Phase)
				}
			}
			if prev, ok := techs[ext]; ok && prev.gone == "" && t.gone != "" {
				continue // keep the live object when a revoked one shares the id
			}
			techs[ext] = t
		}
	}
	if r.Attack.Version == "" || len(techs) == 0 {
		return errors.New("the bundle has no ATT&CK collection or techniques")
	}
	for id, t := range techs {
		for _, s := range t.shortTactics {
			t.tactics = append(t.tactics, tacByShort[s])
		}
		sort.Strings(t.tactics)
		techs[id] = t
	}
	r.Attack.Checked = true
	use := attackIDs()
	ids := make([]string, 0, len(use))
	for id := range use {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		t, ok := techs[id]
		switch {
		case !ok:
			r.Problems = append(r.Problems, fmt.Sprintf("%s: unknown in ATT&CK %s (used by %s)", id, r.Attack.Version, strings.Join(use[id], ", ")))
		case t.gone != "":
			r.Problems = append(r.Problems, fmt.Sprintf("%s: %s in ATT&CK %s (used by %s)", id, t.gone, r.Attack.Version, strings.Join(use[id], ", ")))
		}
	}
	for _, e := range detect.Catalogue() {
		t, ok := techs[e.ID]
		if !ok || t.gone != "" {
			continue
		}
		if e.Name != t.name {
			r.Problems = append(r.Problems, fmt.Sprintf("%s: named %q, ATT&CK says %q", e.ID, e.Name, t.name))
		}
		if len(e.Tactics) > 0 {
			ours := make([]string, 0, len(e.Tactics))
			for _, ta := range e.Tactics {
				ours = append(ours, string(ta))
			}
			sort.Strings(ours)
			if strings.Join(ours, ",") != strings.Join(t.tactics, ",") {
				r.Problems = append(r.Problems, fmt.Sprintf("%s: tactics %v, ATT&CK says %v", e.ID, ours, t.tactics))
			}
		}
	}
	ours := map[string]string{}
	for _, ta := range detect.TacticNames() {
		ours[ta[0]] = ta[1]
		if name, ok := tacName[ta[0]]; !ok {
			r.Problems = append(r.Problems, fmt.Sprintf("tactic %s: unknown in ATT&CK %s", ta[0], r.Attack.Version))
		} else if name != ta[1] {
			r.Problems = append(r.Problems, fmt.Sprintf("tactic %s: named %q, ATT&CK says %q", ta[0], ta[1], name))
		}
	}
	for id, name := range tacName {
		if _, ok := ours[id]; !ok {
			r.Problems = append(r.Problems, fmt.Sprintf("tactic %s %q: in ATT&CK %s, missing from GHOST", id, name, r.Attack.Version))
		}
	}
	sort.Strings(r.Problems)
	return nil
}

func (r attackCoverage) markdown() string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Couverture MITRE ATT&CK de GHOST\n\nProduite le %s", r.GeneratedAt)
	if r.GHOST.Commit != "" {
		fmt.Fprintf(&b, ", GHOST commit `%.12s`", r.GHOST.Commit)
	}
	if r.Attack.Checked {
		fmt.Fprintf(&b, ", vérifiée contre ATT&CK Enterprise **v%s** (%s).\n\n", r.Attack.Version, r.Attack.Modified)
	} else {
		b.WriteString(", **non vérifiée** contre une version publiée d'ATT&CK.\n\n")
	}
	fmt.Fprintf(&b, "## Blue : %d techniques couvertes par au moins une règle\n\n| Tactique | Techniques |\n|---|---|\n", len(r.Blue.Techniques))
	for _, t := range r.Blue.Tactics {
		fmt.Fprintf(&b, "| %s %s | %d |\n", t.ID, t.Name, t.Techniques)
	}
	b.WriteString("\n| Technique | Règles |\n|---|---|\n")
	for _, t := range r.Blue.Techniques {
		fmt.Fprintf(&b, "| %s %s | %s |\n", t.ID, t.Name, strings.Join(t.Rules, ", "))
	}
	fmt.Fprintf(&b, "\n## Red : %d techniques réalisées par un moteur, %d manques déclarés\n\n| ATT&CK | Technique GHOST | Niveau | Moteur |\n|---|---|---|---|\n", len(r.Red.Covered), len(r.Red.Gaps))
	for _, t := range r.Red.Covered {
		fmt.Fprintf(&b, "| %s | %s | %s | %s |\n", t.ID, t.Technique, t.Level, t.Engine)
	}
	for _, t := range r.Red.Gaps {
		fmt.Fprintf(&b, "| %s | %s | %s | *manque* |\n", t.ID, t.Technique, t.Level)
	}
	if len(r.Problems) > 0 {
		b.WriteString("\n## Écarts avec ATT&CK\n\n")
		for _, p := range r.Problems {
			fmt.Fprintf(&b, "- %s\n", p)
		}
	}
	b.WriteString("\n## Limites\n\n")
	for _, l := range r.Limits {
		fmt.Fprintf(&b, "- %s\n", l)
	}
	return b.String()
}
