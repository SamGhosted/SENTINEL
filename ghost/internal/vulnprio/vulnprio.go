// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package vulnprio prioritizes the known weaknesses found on the inventory
// (package vuln) with two threat intelligence sources supplied OFFLINE by
// the administrator (§4.5 of the November 2026 report):
//   - the CISA catalogue of Known Exploited Vulnerabilities (KEV, JSON):
//     the weakness is exploited somewhere in the world;
//   - the FIRST Exploit Prediction Scoring System (EPSS, CSV, optionally
//     gzip): the probability of exploitation in the next 30 days.
//
// It keeps three statuses apart:
//   - published: in the CVE data set (not reported here unless it matches);
//   - relevant: it matches a product and version of the inventory (probable:
//     a banner or package list is what the software claims);
//   - exploited in the wild: listed by KEV. This is NOT an exploitation
//     confirmed on the client's asset: only an investigation establishes
//     that.
//
// Freshness is part of the answer: each source carries its date, a source
// older than its freshness limit is flagged stale and lowers the
// confidence of the prioritization (a weakness absent from a stale KEV is
// "unknown", not "not exploited").
//
// Imported data is never an instruction: only identifiers, dates, flags and
// scores are read, validated and bounded; free text (descriptions, required
// actions) is ignored. A priority is a recommendation for a human; nothing
// here triggers an action, and no single indicator is enough for one.
// No network access, no clock: the caller passes the time.
package vulnprio

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/vuln"
)

// Bounds of the imported files.
const (
	MaxKEVBytes  = 32 << 20
	MaxEPSSBytes = 64 << 20 // uncompressed
	MaxEntries   = 1_000_000
)

// Freshness limits: KEV is updated on working days, EPSS daily.
const (
	KEVFreshFor  = 14 * 24 * time.Hour
	EPSSFreshFor = 7 * 24 * time.Hour
)

var cveRe = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,7}$`)

// KEVEntry is what is kept of one catalogue entry.
type KEVEntry struct {
	DateAdded  time.Time
	DueDate    time.Time // remediation due date for US federal agencies (an indication)
	Ransomware bool      // known use in ransomware campaigns
}

// KEV is the imported catalogue.
type KEV struct {
	Version  string
	Released time.Time
	Entries  map[string]KEVEntry
}

func parseDay(s string) (time.Time, error) { return time.Parse("2006-01-02", s) }

// ParseKEV reads the CISA KEV JSON feed. Unknown fields are ignored (the
// publisher adds some); the fields read are validated, and an invalid entry
// refuses the whole file.
func ParseKEV(raw []byte) (KEV, error) {
	if len(raw) == 0 || len(raw) > MaxKEVBytes {
		return KEV{}, errors.New("vulnprio: KEV file is empty or too large")
	}
	var f struct {
		CatalogVersion  string `json:"catalogVersion"`
		DateReleased    string `json:"dateReleased"`
		Vulnerabilities []struct {
			CVE        string `json:"cveID"`
			DateAdded  string `json:"dateAdded"`
			DueDate    string `json:"dueDate"`
			Ransomware string `json:"knownRansomwareCampaignUse"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		return KEV{}, fmt.Errorf("vulnprio: KEV: %w", err)
	}
	rel, err := time.Parse(time.RFC3339, f.DateReleased)
	if err != nil {
		return KEV{}, errors.New("vulnprio: KEV: invalid dateReleased")
	}
	if len(f.CatalogVersion) == 0 || len(f.CatalogVersion) > 32 || len(f.Vulnerabilities) == 0 || len(f.Vulnerabilities) > MaxEntries {
		return KEV{}, errors.New("vulnprio: KEV: missing version or entries")
	}
	k := KEV{Version: f.CatalogVersion, Released: rel.UTC(), Entries: make(map[string]KEVEntry, len(f.Vulnerabilities))}
	for i, v := range f.Vulnerabilities {
		added, err := parseDay(v.DateAdded)
		if !cveRe.MatchString(v.CVE) || err != nil {
			return KEV{}, fmt.Errorf("vulnprio: KEV entry %d: invalid identifier or date", i)
		}
		e := KEVEntry{DateAdded: added}
		if v.DueDate != "" {
			if e.DueDate, err = parseDay(v.DueDate); err != nil {
				return KEV{}, fmt.Errorf("vulnprio: KEV entry %s: invalid due date", v.CVE)
			}
		}
		switch v.Ransomware {
		case "Known":
			e.Ransomware = true
		case "Unknown", "":
		default:
			return KEV{}, fmt.Errorf("vulnprio: KEV entry %s: invalid ransomware flag", v.CVE)
		}
		k.Entries[v.CVE] = e
	}
	return k, nil
}

// EPSSScore is one score.
type EPSSScore struct {
	Probability float64 // 0..1
	Percentile  float64 // 0..1
}

// EPSS is the imported score file.
type EPSS struct {
	Model     string
	ScoreDate time.Time
	Scores    map[string]EPSSScore
}

// ParseEPSS reads the EPSS CSV file (gzip or plain): a first comment line
// "#model_version:...,score_date:...", a header "cve,epss,percentile", then
// one line per CVE.
func ParseEPSS(raw []byte) (EPSS, error) {
	var r io.Reader = bytes.NewReader(raw)
	if len(raw) >= 2 && raw[0] == 0x1f && raw[1] == 0x8b {
		z, err := gzip.NewReader(r)
		if err != nil {
			return EPSS{}, fmt.Errorf("vulnprio: EPSS: %w", err)
		}
		defer func() { _ = z.Close() }()
		r = z
	}
	sc := bufio.NewScanner(io.LimitReader(r, MaxEPSSBytes+1))
	sc.Buffer(make([]byte, 0, 4096), 1024)
	e := EPSS{Scores: map[string]EPSSScore{}}
	n, read := 0, 0
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		read += len(sc.Bytes()) + 1
		n++
		switch {
		case n == 1:
			if !strings.HasPrefix(line, "#") {
				return EPSS{}, errors.New("vulnprio: EPSS: missing model and score date line")
			}
			for _, kv := range strings.Split(strings.TrimPrefix(line, "#"), ",") {
				k, v, _ := strings.Cut(kv, ":")
				switch k {
				case "model_version":
					if len(v) > 32 {
						return EPSS{}, errors.New("vulnprio: EPSS: invalid model version")
					}
					e.Model = v
				case "score_date":
					t, err := time.Parse(time.RFC3339, v)
					if err != nil {
						return EPSS{}, errors.New("vulnprio: EPSS: invalid score date")
					}
					e.ScoreDate = t.UTC()
				}
			}
		case n == 2:
			if line != "cve,epss,percentile" {
				return EPSS{}, errors.New("vulnprio: EPSS: unexpected header")
			}
		default:
			if line == "" {
				continue
			}
			f := strings.Split(line, ",")
			if len(f) != 3 || !cveRe.MatchString(f[0]) {
				return EPSS{}, fmt.Errorf("vulnprio: EPSS line %d: invalid", n)
			}
			p, err1 := strconv.ParseFloat(f[1], 64)
			q, err2 := strconv.ParseFloat(f[2], 64)
			if err1 != nil || err2 != nil || !(p >= 0 && p <= 1) || !(q >= 0 && q <= 1) {
				return EPSS{}, fmt.Errorf("vulnprio: EPSS line %d: invalid score", n)
			}
			if len(e.Scores) >= MaxEntries {
				return EPSS{}, errors.New("vulnprio: EPSS: too many entries")
			}
			e.Scores[f[0]] = EPSSScore{Probability: p, Percentile: q}
		}
	}
	if err := sc.Err(); err != nil {
		return EPSS{}, fmt.Errorf("vulnprio: EPSS: %w", err)
	}
	if read > MaxEPSSBytes {
		return EPSS{}, errors.New("vulnprio: EPSS: file too large")
	}
	if e.ScoreDate.IsZero() || len(e.Scores) == 0 {
		return EPSS{}, errors.New("vulnprio: EPSS: missing score date or scores")
	}
	return e, nil
}

// Status of a weakness on the inventory.
const (
	StatusRelevant  = "relevant"              // matches the inventory (probable)
	StatusExploited = "exploited_in_the_wild" // and listed by KEV
)

// Priority levels, from P1 (act first) to P4.
const (
	P1 = "P1"
	P2 = "P2"
	P3 = "P3"
	P4 = "P4"
)

// Freshness of the intelligence used.
type Freshness struct {
	KEVVersion  string   `json:"kev_version,omitempty"`
	KEVAgeDays  int      `json:"kev_age_days"`  // -1 without KEV
	EPSSAgeDays int      `json:"epss_age_days"` // -1 without EPSS
	Stale       bool     `json:"stale"`         // a source is older than its limit, or missing
	Notes       []string `json:"notes"`
}

// Item is one weakness on one component, prioritized.
type Item struct {
	CVE            string         `json:"cve"`
	Component      vuln.Component `json:"component"`
	CVSS           float64        `json:"cvss"`
	Status         string         `json:"status"`
	KEV            bool           `json:"kev"`
	KEVAdded       string         `json:"kev_added,omitempty"`
	KEVDue         string         `json:"kev_due,omitempty"`
	Ransomware     bool           `json:"ransomware"`
	EPSS           float64        `json:"epss"`            // -1: no score
	EPSSPercentile float64        `json:"epss_percentile"` // -1: no score
	Exposed        bool           `json:"exposed"`         // seen from the network (netmap), not only installed
	Criticality    string         `json:"criticality,omitempty"`
	Priority       string         `json:"priority"`
	// BRisk is the business-risk score 0..100 and its band (E31), set when a
	// business profile was given for the target.
	BRisk          int      `json:"b_risk,omitempty"`
	BRiskBand      string   `json:"b_risk_band,omitempty"`
	BRiskNote      string   `json:"b_risk_note,omitempty"`
	Confidence     string   `json:"confidence"` // probable, or low when the intelligence is stale
	Reasons        []string `json:"reasons"`
	Recommendation string   `json:"recommendation"`
}

// Result is the prioritized list, most urgent first.
type Result struct {
	Format    string    `json:"format"`
	At        time.Time `json:"at"`
	Freshness Freshness `json:"freshness"`
	Items     []Item    `json:"items"`
	Limits    []string  `json:"limits"`
}

// ResultFormat identifies a Result.
const ResultFormat = "ghost.vulnprio.v1"

// Criticality of a target, set by the administrator (asset inventory).
const (
	CriticalityHigh = "high" // domain controller, production, medical or industrial system
	CriticalityLow  = "low"
)

func days(d time.Duration) int { return int(math.Floor(d.Hours() / 24)) }

// Prioritize ranks the matches of rep. kev and epss are optional (nil);
// criticality maps a target to CriticalityHigh or CriticalityLow (absent:
// normal). now is the time of the evaluation.
func Prioritize(rep vuln.Report, kev *KEV, epss *EPSS, criticality map[string]string, now time.Time) Result {
	return PrioritizeWithProfiles(rep, kev, epss, criticality, nil, now)
}

// PrioritizeWithProfiles also computes a business-risk score per item from a
// per-target business profile (E31). profiles may be nil.
func PrioritizeWithProfiles(rep vuln.Report, kev *KEV, epss *EPSS, criticality map[string]string, profiles map[string]BusinessProfile, now time.Time) Result {
	now = now.UTC()
	fr := Freshness{KEVAgeDays: -1, EPSSAgeDays: -1, Notes: []string{}}
	if kev == nil {
		fr.Stale = true
		fr.Notes = append(fr.Notes, "no KEV catalogue: exploitation in the wild unknown")
	} else {
		fr.KEVVersion, fr.KEVAgeDays = kev.Version, days(now.Sub(kev.Released))
		if now.Sub(kev.Released) > KEVFreshFor {
			fr.Stale = true
			fr.Notes = append(fr.Notes, fmt.Sprintf("KEV catalogue %d days old (limit %d): weaknesses added since are missing", fr.KEVAgeDays, days(KEVFreshFor)))
		}
	}
	if epss == nil {
		fr.Stale = true
		fr.Notes = append(fr.Notes, "no EPSS scores: probability of exploitation unknown")
	} else {
		fr.EPSSAgeDays = days(now.Sub(epss.ScoreDate))
		if now.Sub(epss.ScoreDate) > EPSSFreshFor {
			fr.Stale = true
			fr.Notes = append(fr.Notes, fmt.Sprintf("EPSS scores %d days old (limit %d)", fr.EPSSAgeDays, days(EPSSFreshFor)))
		}
	}
	res := Result{Format: ResultFormat, At: now, Freshness: fr, Items: []Item{}, Limits: []string{
		"a match is probable: a banner or package list is what the software claims",
		"KEV lists weaknesses exploited somewhere in the world, not on this asset: only an investigation confirms an exploitation here",
		"a priority is a recommendation: no action is triggered from it",
	}}
	for _, m := range rep.Matches {
		it := Item{CVE: m.CVE, Component: m.Component, CVSS: m.CVSS, Status: StatusRelevant, EPSS: -1, EPSSPercentile: -1,
			Exposed: m.Component.Source == "netmap", Criticality: criticality[m.Component.Target], Confidence: "probable", Reasons: []string{}}
		if kev != nil {
			if k, ok := kev.Entries[m.CVE]; ok {
				it.KEV, it.Status, it.Ransomware = true, StatusExploited, k.Ransomware
				it.KEVAdded = k.DateAdded.Format("2006-01-02")
				if !k.DueDate.IsZero() {
					it.KEVDue = k.DueDate.Format("2006-01-02")
				}
				it.Reasons = append(it.Reasons, "listed by CISA KEV: exploited in the wild")
				if k.Ransomware {
					it.Reasons = append(it.Reasons, "known use in ransomware campaigns")
				}
			}
		}
		if epss != nil {
			if s, ok := epss.Scores[m.CVE]; ok {
				it.EPSS, it.EPSSPercentile = s.Probability, s.Percentile
				it.Reasons = append(it.Reasons, fmt.Sprintf("EPSS %.1f %% (percentile %.0f)", s.Probability*100, s.Percentile*100))
			}
		}
		if it.Exposed {
			it.Reasons = append(it.Reasons, "reachable from the network")
		}
		if it.Criticality == CriticalityHigh {
			it.Reasons = append(it.Reasons, "critical asset")
		}
		likely := it.EPSS >= 0.1 || it.EPSSPercentile >= 0.95
		exposedOrCritical := it.Exposed || it.Criticality == CriticalityHigh
		switch {
		case it.KEV && (exposedOrCritical || it.Ransomware):
			it.Priority = P1
		case it.KEV, likely && exposedOrCritical, it.CVSS >= 9 && exposedOrCritical:
			it.Priority = P2
		case likely, it.CVSS >= 7:
			it.Priority = P3
		default:
			it.Priority = P4
		}
		if it.Criticality == CriticalityLow && it.Priority != P1 && it.Priority != P4 {
			it.Priority = "P" + strconv.Itoa(int(it.Priority[1]-'0')+1)
			it.Reasons = append(it.Reasons, "low-criticality asset")
		}
		if fr.Stale {
			it.Confidence = "low"
		}
		it.Recommendation = fmt.Sprintf("apply the vendor fix for %s on %s (%s %s), then re-test", m.CVE, m.Component.Target, m.Component.Product, m.Component.Version)
		if it.KEVDue != "" {
			it.Recommendation += "; CISA due date " + it.KEVDue
		}
		if profiles != nil {
			if pr, ok := profiles[it.Component.Target]; ok {
				it.BRisk, it.BRiskBand, it.BRiskNote = BusinessRisk(it, pr)
			}
		}
		res.Items = append(res.Items, it)
	}
	sort.SliceStable(res.Items, func(i, j int) bool {
		a, b := res.Items[i], res.Items[j]
		if a.Priority != b.Priority {
			return a.Priority < b.Priority
		}
		if a.EPSS != b.EPSS {
			return a.EPSS > b.EPSS
		}
		if a.CVSS != b.CVSS {
			return a.CVSS > b.CVSS
		}
		return a.CVE+a.Component.Target < b.CVE+b.Component.Target
	})
	return res
}
