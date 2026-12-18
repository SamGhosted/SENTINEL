// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package pkgvuln

import (
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
	"github.com/SamGhosted/SENTINEL/ghost/internal/report"
	"github.com/SamGhosted/SENTINEL/ghost/internal/vulnprio"
)

// affected says whether version v is affected by an advisory, and the
// fixed version that removes it ("" when no fix is published).
func affected(k Kind, a Advisory, v string) (bool, string) {
	for _, x := range a.Versions {
		if Compare(k, x, v) == 0 {
			return true, firstFixed(k, a, v)
		}
	}
	in := false
	var fix string
	for _, e := range a.Events {
		switch {
		case e.Introduced != "":
			if e.Introduced == "0" || Compare(k, v, e.Introduced) >= 0 {
				in = true
			}
		case e.Fixed != "":
			if in && Compare(k, v, e.Fixed) < 0 {
				return true, e.Fixed
			}
			in = false
		case e.LastAffected != "":
			if in && Compare(k, v, e.LastAffected) <= 0 {
				return true, ""
			}
			in = false
		}
	}
	return in, fix
}

func firstFixed(k Kind, a Advisory, v string) string {
	var best string
	for _, e := range a.Events {
		if e.Fixed != "" && Compare(k, v, e.Fixed) < 0 && (best == "" || Compare(k, e.Fixed, best) < 0) {
			best = e.Fixed
		}
	}
	return best
}

// Vulnerability is one weakness of one installed package, all advisories
// about the same CVE merged.
type Vulnerability struct {
	Package    string   `json:"package"` // OSV (source) name
	Installed  string   `json:"installed"`
	Binaries   []string `json:"binaries"` // installed binary packages built from it
	ID         string   `json:"id"`       // CVE when known, else the advisory id
	Advisories []string `json:"advisories"`
	Fixed      string   `json:"fixed"` // version to install; "" = no fix published yet
	// FixedPro is the fixed version published only through Ubuntu Pro (ESM),
	// when the public archive has none (lab correction C28).
	FixedPro    string  `json:"fixed_pro,omitempty"`
	Summary     string  `json:"summary"`
	CVSS        float64 `json:"cvss"`
	Priority    string  `json:"priority"`
	KEV         bool    `json:"kev"`        // exploited in the wild (CISA KEV)
	Ransomware  bool    `json:"ransomware"` // used in ransomware campaigns (KEV)
	EPSS        float64 `json:"epss"`       // probability of exploitation within 30 days
	Severity    string  `json:"severity"`   // high, medium, low, info
	Remediation string  `json:"remediation"`
}

// Report is the assessment of one system.
type Report struct {
	Format     string          `json:"format"`
	Host       string          `json:"host"`
	Ecosystem  string          `json:"ecosystem"`
	Packages   int             `json:"packages"`
	Vulns      []Vulnerability `json:"vulnerabilities"`
	FixableNow int             `json:"fixable_now"`
	NoFixYet   int             `json:"no_fix_yet"`
	KEVCount   int             `json:"kev"`
	// Pending counts the weaknesses without a published fix that matter
	// (medium or above): the vendor's correction is awaited. Informational
	// counts those without a fix that the distribution itself rates
	// negligible or low: listed, never mixed with what must be done now
	// (lab correction C5, where 22 033 of 22 098 lines were of this kind).
	Pending int `json:"pending"`
	// FixableWithPro counts the weaknesses without a public fix whose fix is
	// published for Ubuntu Pro (ESM) subscribers.
	FixableWithPro int `json:"fixable_with_pro"`
	Informational  int `json:"informational"`
	// UniqueCVEs counts each CVE once, however many source packages carry
	// it (a kernel CVE is tracked against every kernel source package).
	UniqueCVEs int `json:"unique_cves"`
	// KEVLoaded and EPSSLoaded say whether the exploitation catalogues were
	// available: without them a KEV count of 0 means "unknown" (C6).
	KEVLoaded  bool     `json:"kev_loaded"`
	EPSSLoaded bool     `json:"epss_loaded"`
	DBRecords  int      `json:"db_records"`
	DBSkipped  int      `json:"db_skipped"`
	Limits     []string `json:"limits"`
}

// ReportFormat identifies a report.
const ReportFormat = "ghost.pkgvuln.v1"

func severity(v Vulnerability) string {
	s := "low"
	switch {
	case v.CVSS >= 7:
		s = "high"
	case v.CVSS >= 4:
		s = "medium"
	case v.CVSS == 0:
		switch v.Priority {
		case "critical", "high":
			s = "high"
		case "medium":
			s = "medium"
		case "negligible", "unimportant":
			s = "info"
		}
	}
	if v.KEV || v.EPSS >= 0.5 {
		s = "high" // exploited or very likely to be: whatever its base score
	} else if v.EPSS >= 0.1 && s == "low" {
		s = "medium"
	}
	if v.Fixed == "" && !v.KEV && v.EPSS < 0.1 {
		switch v.Priority {
		case "negligible", "unimportant", "low":
			// No fix, and the distribution itself rates it minor: nothing
			// to do now; reported for information only (lab C5).
			return "info"
		}
	}
	return s
}

// ProEcosystem names the Ubuntu Pro (ESM) ecosystem of an Ubuntu release
// ("Ubuntu:20.04:LTS" → "Ubuntu:Pro:20.04:LTS"), "" for anything else.
func ProEcosystem(eco string) string {
	if rest, ok := strings.CutPrefix(eco, "Ubuntu:"); ok && !strings.HasPrefix(rest, "Pro:") {
		return "Ubuntu:Pro:" + rest
	}
	return ""
}

// Assess matches an inventory against the database.
func Assess(host string, inv Inventory, db Database, kev *vulnprio.KEV, epss *vulnprio.EPSS) (Report, error) {
	return AssessWithPro(host, inv, db, nil, kev, epss)
}

// AssessWithPro also looks up, for each weakness without a public fix, the
// fix published through Ubuntu Pro (pro: the index of ProEcosystem, or nil).
func AssessWithPro(host string, inv Inventory, db Database, pro *Database, kev *vulnprio.KEV, epss *vulnprio.EPSS) (Report, error) {
	if err := inv.Check(); err != nil {
		return Report{}, err
	}
	if db.Ecosystem != inv.Ecosystem {
		return Report{}, fmt.Errorf("pkgvuln: database is for %q, inventory for %q", db.Ecosystem, inv.Ecosystem)
	}
	k := KindOf(inv.Ecosystem)
	r := Report{Format: ReportFormat, Host: host, Ecosystem: inv.Ecosystem, Packages: len(inv.Items), DBRecords: db.Records, DBSkipped: db.Skipped,
		KEVLoaded: kev != nil, EPSSLoaded: epss != nil}
	type src struct{ name, ver string }
	bins := map[src][]string{}
	for _, p := range inv.Items {
		n, v := inv.key(p)
		bins[src{n, v}] = append(bins[src{n, v}], p.Name)
	}
	merged := map[string]*Vulnerability{}
	for s, b := range bins {
		for _, a := range db.ByPackage[s.name] {
			hit, fixed := affected(k, a, s.ver)
			if !hit {
				continue
			}
			ids := a.CVEs
			if len(ids) == 0 {
				ids = []string{a.ID}
			}
			for _, id := range ids {
				key := s.name + "\x00" + s.ver + "\x00" + id
				v := merged[key]
				if v == nil {
					sort.Strings(b)
					v = &Vulnerability{Package: s.name, Installed: s.ver, Binaries: b, ID: id, Summary: a.Summary, Priority: a.Priority}
					merged[key] = v
				}
				v.Advisories = append(v.Advisories, a.ID)
				if fixed != "" && (v.Fixed == "" || Compare(k, fixed, v.Fixed) < 0) {
					v.Fixed = fixed
				}
				if a.CVSS != "" && v.CVSS == 0 {
					if sc, _, err := report.ParseCVSS(a.CVSS); err == nil {
						v.CVSS = sc
					}
				}
				if v.Priority == "" {
					v.Priority = a.Priority
				}
			}
		}
	}
	cves := map[string]bool{}
	for _, v := range merged {
		cves[v.ID] = true
		sort.Strings(v.Advisories)
		if kev != nil {
			if e, ok := kev.Entries[v.ID]; ok {
				v.KEV, v.Ransomware = true, e.Ransomware
			}
		}
		if epss != nil {
			v.EPSS = epss.Scores[v.ID].Probability
		}
		v.Severity = severity(*v)
		if v.Fixed != "" {
			v.Remediation = fmt.Sprintf("Mettre à jour le paquet %s vers la version %s ou ultérieure (mise à jour de la distribution : apt, dnf ou apk), puis redémarrer les services concernés.", v.Package, v.Fixed)
			r.FixableNow++
		} else if fp := proFix(k, pro, v); fp != "" {
			v.FixedPro = fp
			v.Remediation = fmt.Sprintf("Correctif publié uniquement pour Ubuntu Pro (ESM) : version %s du paquet %s. Activer Ubuntu Pro (pro attach), "+
				"ou migrer vers une version d'Ubuntu encore maintenue (24.04 LTS).", fp, v.Package)
			r.FixableWithPro++
		} else {
			v.Remediation = "Aucun correctif publié par la distribution pour l'instant : réduire l'exposition (désactiver ou isoler le composant), surveiller la publication du correctif."
			r.NoFixYet++
			if v.Severity == "info" || v.Severity == "low" {
				r.Informational++
			} else {
				r.Pending++
			}
		}
		if v.KEV {
			r.KEVCount++
		}
		r.Vulns = append(r.Vulns, *v)
	}
	r.UniqueCVEs = len(cves)
	rank := map[string]int{"high": 0, "medium": 1, "low": 2, "info": 3}
	sort.Slice(r.Vulns, func(i, j int) bool {
		a, b := r.Vulns[i], r.Vulns[j]
		if a.KEV != b.KEV {
			return a.KEV
		}
		if rank[a.Severity] != rank[b.Severity] {
			return rank[a.Severity] < rank[b.Severity]
		}
		if a.EPSS != b.EPSS {
			return a.EPSS > b.EPSS
		}
		if a.Package != b.Package {
			return a.Package < b.Package
		}
		return a.ID < b.ID
	})
	r.Limits = []string{
		"exact comparison with the versions the distribution publishes as fixed (OSV), on the installed package database",
		"a fixed package still needs the service (or the system, for the kernel) to be restarted: a running process may keep the old code",
		"software installed outside the package manager (archives, containers, language libraries) is not covered here (see Trivy import)",
	}
	if db.Skipped > 0 {
		r.Limits = append(r.Limits, fmt.Sprintf("%d database record(s) could not be read and were skipped", db.Skipped))
	}
	if !r.KEVLoaded {
		r.Limits = append(r.Limits, "catalogue CISA KEV non chargé : les vulnérabilités exploitées dans le monde ne sont pas repérées (ghost-pkgvuln update le télécharge)")
	}
	if !r.EPSSLoaded {
		r.Limits = append(r.Limits, "scores EPSS non chargés : la probabilité d'exploitation n'est pas prise en compte dans la gravité")
	}
	return r, nil
}

// Findings turns the report into common findings (one per package and CVE).
func Findings(r Report, reportSHA, observedAt string) ([]finding.Finding, error) {
	var out []finding.Finding
	for i, v := range r.Vulns {
		sev := finding.Severity(v.Severity)
		ex, _ := json.Marshal(v)
		title := fmt.Sprintf("%s in %s %s", v.ID, v.Package, v.Installed)
		if v.Fixed == "" {
			title += " (no fix yet)"
		}
		if v.KEV {
			title += " (exploited in the wild)"
		}
		f, err := finding.New(finding.Draft{
			Engine: "pkgvuln", Technique: "authenticated-package-review", Target: "host:" + strings.ReplaceAll(r.Host, " ", "_"),
			Rule: ruleID(v.ID), Title: title, Key: v.Package + "@" + v.Installed,
			Severity: sev, Confidence: finding.Confirmed,
			EvidenceOf: finding.Evidence{Ref: finding.Ref(reportSHA, fmt.Sprintf("/vulnerabilities/%d", i)), SHA256: finding.Digest(string(ex))},
			ObservedAt: observedAt,
		})
		if err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	finding.Sort(out)
	return out, nil
}

func ruleID(id string) string {
	var b strings.Builder
	for _, c := range id {
		if c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '.' || c == '_' {
			b.WriteRune(c)
		}
	}
	s := b.String()
	if len(s) > 64 {
		s = s[:64]
	}
	if s == "" {
		s = "PKG-UNKNOWN"
	}
	return s
}

// proFix returns the Ubuntu Pro fixed version of v's CVE for its source
// package and installed version, "" when none.
func proFix(k Kind, pro *Database, v *Vulnerability) string {
	if pro == nil {
		return ""
	}
	best := ""
	for _, a := range pro.ByPackage[v.Package] {
		if !slices.Contains(a.CVEs, v.ID) && a.ID != v.ID {
			continue
		}
		if hit, fixed := affected(k, a, v.Installed); hit && fixed != "" && (best == "" || Compare(k, fixed, best) < 0) {
			best = fixed
		}
	}
	return best
}
