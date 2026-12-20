// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package detect

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// MITRE ATT&CK mapping (palier D3). A rule names the techniques it detects;
// alerts carry them; Coverage tells which techniques and tactics the active
// ruleset covers (the coverage measure of §15.2 builds on it).
//
// GHOST embeds the part of the ATT&CK Enterprise catalogue its rules and
// connectors relate to. A rule may name a technique outside that catalogue
// (the identifier is checked, not the name): Coverage lists it as
// "unlisted" rather than guessing its tactics.

// Tactic is an ATT&CK tactic identifier (TA....).
type Tactic string

// The ATT&CK Enterprise tactics, in kill-chain order.
var tactics = []struct {
	ID   Tactic
	Name string
}{
	{"TA0043", "Reconnaissance"},
	{"TA0042", "Resource Development"},
	{"TA0001", "Initial Access"},
	{"TA0002", "Execution"},
	{"TA0003", "Persistence"},
	{"TA0004", "Privilege Escalation"},
	{"TA0005", "Stealth"},            // "Defense Evasion" before ATT&CK v20
	{"TA0112", "Defense Impairment"}, // new in ATT&CK v20
	{"TA0006", "Credential Access"},
	{"TA0007", "Discovery"},
	{"TA0008", "Lateral Movement"},
	{"TA0009", "Collection"},
	{"TA0011", "Command and Control"},
	{"TA0010", "Exfiltration"},
	{"TA0040", "Impact"},
}

// Technique is one entry of the embedded catalogue.
type Technique struct {
	ID      string   `json:"id"`
	Name    string   `json:"name"`
	Tactics []Tactic `json:"tactics"`
}

// catalogue is the embedded part of ATT&CK Enterprise. A sub-technique
// carries the tactics of its parent.
var catalogue = map[string]Technique{}

func init() {
	for _, t := range []Technique{
		{"T1595", "Active Scanning", []Tactic{"TA0043"}},
		{"T1505", "Server Software Component", []Tactic{"TA0003"}},
		{"T1059.007", "JavaScript", nil},
		{"T1189", "Drive-by Compromise", []Tactic{"TA0001"}},
		{"T1557", "Adversary-in-the-Middle", []Tactic{"TA0006", "TA0009"}},
		{"T1595.002", "Vulnerability Scanning", nil},
		{"T1595.003", "Wordlist Scanning", nil},
		{"T1190", "Exploit Public-Facing Application", []Tactic{"TA0001"}},
		{"T1499", "Endpoint Denial of Service", []Tactic{"TA0040"}},
		{"T1078", "Valid Accounts", []Tactic{"TA0001", "TA0003", "TA0004", "TA0005"}},
		{"T1078.002", "Domain Accounts", nil},
		{"T1078.003", "Local Accounts", nil},
		{"T1078.004", "Cloud Accounts", nil},
		{"T1133", "External Remote Services", []Tactic{"TA0001", "TA0003"}},
		{"T1200", "Hardware Additions", []Tactic{"TA0001"}},
		{"T1059", "Command and Scripting Interpreter", []Tactic{"TA0002"}},
		{"T1136", "Create Account", []Tactic{"TA0003"}},
		{"T1136.001", "Local Account", nil},
		{"T1136.002", "Domain Account", nil},
		{"T1136.003", "Cloud Account", nil},
		{"T1098", "Account Manipulation", []Tactic{"TA0003", "TA0004"}},
		{"T1543", "Create or Modify System Process", []Tactic{"TA0003", "TA0004"}},
		{"T1543.003", "Windows Service", nil},
		{"T1548", "Abuse Elevation Control Mechanism", []Tactic{"TA0004"}},
		{"T1548.003", "Sudo and Sudo Caching", nil},
		{"T1070", "Indicator Removal", []Tactic{"TA0005"}},
		{"T1600", "Weaken Encryption", []Tactic{"TA0112"}},
		// ATT&CK v20 moved log clearing and defence impairment to T1685
		// (tactic TA0112); T1070.001/.002 and T1562* are revoked.
		{"T1685", "Disable or Modify Tools", []Tactic{"TA0112"}},
		{"T1685.001", "Disable or Modify Windows Event Log", nil},
		{"T1685.002", "Disable or Modify Cloud Log", nil},
		{"T1685.005", "Clear Windows Event Logs", nil},
		{"T1685.006", "Clear Linux or Mac System Logs", nil},
		{"T1110", "Brute Force", []Tactic{"TA0006"}},
		{"T1110.001", "Password Guessing", nil},
		{"T1110.003", "Password Spraying", nil},
		{"T1110.004", "Credential Stuffing", nil},
		{"T1046", "Network Service Discovery", []Tactic{"TA0007"}},
		{"T1021", "Remote Services", []Tactic{"TA0008"}},
		{"T1021.001", "Remote Desktop Protocol", nil},
		{"T1021.004", "SSH", nil},
		{"T1071", "Application Layer Protocol", []Tactic{"TA0011"}},
		{"T1571", "Non-Standard Port", []Tactic{"TA0011"}},
		{"T1105", "Ingress Tool Transfer", []Tactic{"TA0011"}},
		{"T1204", "User Execution", []Tactic{"TA0002"}},
		{"T1204.002", "Malicious File", nil},
		{"T1195", "Supply Chain Compromise", []Tactic{"TA0001"}},
		{"T1195.002", "Compromise Software Supply Chain", nil},
		{"T1554", "Compromise Host Software Binary", []Tactic{"TA0003"}},
		{"T1565", "Data Manipulation", []Tactic{"TA0040"}},
		{"T1565.001", "Stored Data Manipulation", nil},
		{"T1041", "Exfiltration Over C2 Channel", []Tactic{"TA0010"}},
		{"T1048", "Exfiltration Over Alternative Protocol", []Tactic{"TA0010"}},
		{"T1531", "Account Access Removal", []Tactic{"TA0040"}},
		{"T1489", "Service Stop", []Tactic{"TA0040"}},
		{"T1486", "Data Encrypted for Impact", []Tactic{"TA0040"}},
		{"T1485", "Data Destruction", []Tactic{"TA0040"}},
	} {
		catalogue[t.ID] = t
	}
	for id, t := range catalogue {
		if parent, _, sub := strings.Cut(id, "."); sub {
			p, ok := catalogue[parent]
			if !ok {
				panic("detect: ATT&CK sub-technique without its parent: " + id)
			}
			t.Tactics = p.Tactics
			catalogue[id] = t
		}
	}
}

var techniqueRE = regexp.MustCompile(`^T[0-9]{4}(\.[0-9]{3})?$`)

// maxTechniques bounds the techniques of one rule.
const maxTechniques = 8

func validateAttack(ids []string) error {
	if len(ids) > maxTechniques {
		return fmt.Errorf("at most %d ATT&CK techniques", maxTechniques)
	}
	seen := map[string]bool{}
	for _, id := range ids {
		if !techniqueRE.MatchString(id) {
			return fmt.Errorf("invalid ATT&CK technique %q (expected T1234 or T1234.001)", id)
		}
		if seen[id] {
			return fmt.Errorf("ATT&CK technique %q listed twice", id)
		}
		seen[id] = true
	}
	return nil
}

// LookupTechnique returns a technique of the embedded catalogue.
func LookupTechnique(id string) (Technique, bool) {
	t, ok := catalogue[id]
	return t, ok
}

// TechniqueCoverage is one technique covered by the active rules.
type TechniqueCoverage struct {
	Technique
	Rules  []string `json:"rules"`
	Listed bool     `json:"listed"` // in GHOST's embedded catalogue
}

// TacticCoverage counts, per tactic, the techniques covered.
type TacticCoverage struct {
	ID         Tactic   `json:"id"`
	Name       string   `json:"name"`
	Techniques []string `json:"techniques"`
	Rules      int      `json:"rules"`
}

// Coverage is the ATT&CK coverage of a ruleset.
type Coverage struct {
	Techniques []TechniqueCoverage `json:"techniques"`
	Tactics    []TacticCoverage    `json:"tactics"`  // every tactic, covered or not
	Unmapped   []string            `json:"unmapped"` // rules naming no technique
}

// CoverageOf reports the techniques and tactics the rules cover. It is
// deterministic: same rules, same report.
func CoverageOf(rules []Rule) Coverage {
	byTech := map[string]*TechniqueCoverage{}
	cov := Coverage{Unmapped: []string{}}
	for _, r := range rules {
		if len(r.Attack) == 0 {
			cov.Unmapped = append(cov.Unmapped, r.ID)
			continue
		}
		for _, id := range r.Attack {
			tc, ok := byTech[id]
			if !ok {
				t, listed := catalogue[id]
				if !listed {
					t = Technique{ID: id}
				}
				tc = &TechniqueCoverage{Technique: t, Listed: listed}
				byTech[id] = tc
			}
			tc.Rules = append(tc.Rules, r.ID)
		}
	}
	ids := make([]string, 0, len(byTech))
	for id := range byTech {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	tacticTechs := map[Tactic][]string{}
	tacticRules := map[Tactic]map[string]bool{}
	for _, id := range ids {
		tc := byTech[id]
		sort.Strings(tc.Rules)
		cov.Techniques = append(cov.Techniques, *tc)
		for _, ta := range tc.Tactics {
			tacticTechs[ta] = append(tacticTechs[ta], id)
			if tacticRules[ta] == nil {
				tacticRules[ta] = map[string]bool{}
			}
			for _, r := range tc.Rules {
				tacticRules[ta][r] = true
			}
		}
	}
	for _, ta := range tactics {
		techs := tacticTechs[ta.ID]
		if techs == nil {
			techs = []string{}
		}
		cov.Tactics = append(cov.Tactics, TacticCoverage{ID: ta.ID, Name: ta.Name, Techniques: techs, Rules: len(tacticRules[ta.ID])})
	}
	sort.Strings(cov.Unmapped)
	if cov.Techniques == nil {
		cov.Techniques = []TechniqueCoverage{}
	}
	return cov
}

// Catalogue returns the embedded ATT&CK techniques, sorted by ID.
func Catalogue() []Technique {
	out := make([]Technique, 0, len(catalogue))
	for _, t := range catalogue {
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// TacticNames returns the embedded tactics, in kill-chain order, as ID and name.
func TacticNames() [][2]string {
	out := make([][2]string, 0, len(tactics))
	for _, t := range tactics {
		out = append(out, [2]string{string(t.ID), t.Name})
	}
	return out
}
