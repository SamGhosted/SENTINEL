// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package cbom

import (
	"fmt"
	"sort"
	"time"
)

// Planning defaults. They are assumptions, written in the report (Basis)
// and never silent.
const (
	// DefaultHorizonYear anchors the plan on NIST IR 8547 (transition to
	// post-quantum cryptography), which disallows RSA and elliptic-curve
	// public-key algorithms after 2035. It is a planning anchor, not a
	// prediction of when a quantum computer exists.
	DefaultHorizonYear = 2035
	// DefaultDataLifetimeYears applies when the request does not say how
	// long the data protected by the service must stay confidential. It is
	// deliberately long: an unknown lifetime is treated as a long one.
	DefaultDataLifetimeYears = 10
	// DefaultMigrationYears is the time the organisation needs to migrate.
	DefaultMigrationYears = 3
)

// Basis states the inputs of the prioritization (Mosca's inequality: data
// is exposed to "harvest now, decrypt later" if lifetime + migration time
// reaches beyond the horizon).
type Basis struct {
	ReferenceYear     int  `json:"reference_year"`
	DataLifetimeYears int  `json:"data_lifetime_years"`
	LifetimeAssumed   bool `json:"data_lifetime_assumed"`
	MigrationYears    int  `json:"migration_years"`
	MigrationAssumed  bool `json:"migration_years_assumed"`
	HorizonYear       int  `json:"horizon_year"`
	// ExposedToHarvest: data protected today is still sensitive when
	// classical public-key cryptography is no longer acceptable.
	ExposedToHarvest bool     `json:"exposed_to_harvest_now_decrypt_later"`
	Standards        []string `json:"standards"`
}

// PlanItem is one migration step.
type PlanItem struct {
	ID       string   `json:"id"`
	Priority string   `json:"priority"` // P1 (first) … P4 (monitor)
	Category string   `json:"category"` // key-establishment, authentication
	Assets   []string `json:"assets"`   // endpoint keys / certificate fingerprints
	Current  string   `json:"current"`
	Target   string   `json:"target"`
	Why      string   `json:"why"`
	Actions  []string `json:"actions"`
}

// Plan is the migration plan towards the NIST post-quantum standards.
type Plan struct {
	Basis Basis      `json:"basis"`
	Items []PlanItem `json:"items"`
}

var standards = []string{
	"FIPS 203 (ML-KEM) — key establishment",
	"FIPS 204 (ML-DSA) — signatures",
	"FIPS 205 (SLH-DSA) — hash-based signatures, conservative choice for long-lived roots",
	"NIST IR 8547 — transition timeline for quantum-vulnerable algorithms",
}

// makePlan builds the plan from the inventory. Deterministic: same inventory,
// same basis, same plan.
func makePlan(eps []Endpoint, b Basis) Plan {
	b.ExposedToHarvest = b.ReferenceYear+b.DataLifetimeYears+b.MigrationYears > b.HorizonYear
	b.Standards = standards
	plan := Plan{Basis: b, Items: []PlanItem{}}

	// Key establishment. Only services we actually handshook with tell us
	// what is negotiated; a published certificate says nothing about it.
	var noPQ, no13 []string
	var current = map[string]bool{}
	for _, ep := range eps {
		if ep.Source != SourceActive || !ep.Reachable || ep.PQHybrid {
			continue
		}
		noPQ = append(noPQ, ep.Key())
		if ep.DefaultGroup != "" {
			current[ep.DefaultGroup] = true
		}
		if !accepted(ep, "TLS 1.3") {
			no13 = append(no13, ep.Key())
		}
	}
	if len(noPQ) > 0 {
		prio, why := "P2", fmt.Sprintf("A classical key exchange (RSA or elliptic curves) can be recorded today and broken later; the data lifetime (%d y) plus migration time (%d y) from %d does not reach past the %d horizon, so this is planned, not urgent.",
			b.DataLifetimeYears, b.MigrationYears, b.ReferenceYear, b.HorizonYear)
		if b.ExposedToHarvest {
			prio, why = "P1", fmt.Sprintf("Traffic recorded today stays sensitive for %d y and migration takes %d y: from %d that reaches past the %d horizon, so recorded sessions may be decrypted later (harvest now, decrypt later). Key establishment comes first.",
				b.DataLifetimeYears, b.MigrationYears, b.ReferenceYear, b.HorizonYear)
		}
		why += assumptions(b)
		actions := []string{
			"Enable the hybrid group X25519MLKEM768 (X25519 + ML-KEM-768, FIPS 203) in TLS 1.3 on every endpoint listed.",
			"Keep the classical group as fallback during the transition; verify with a re-test that a handshake offering only X25519MLKEM768 succeeds.",
		}
		if len(no13) > 0 {
			actions = append([]string{"Enable TLS 1.3 first on: " + joinSorted(no13) + " (prerequisite for hybrid groups)."}, actions...)
		}
		plan.Items = append(plan.Items, PlanItem{
			ID: "PQ-KEX-1", Priority: prio, Category: "key-establishment", Assets: sorted(noPQ),
			Current: currentKex(current),
			Target:  "hybrid X25519MLKEM768, then ML-KEM (FIPS 203)",
			Why:     why, Actions: actions,
		})
	}

	// Authentication: certificates and their signatures.
	var ca, longLeaf, leaf = map[string]bool{}, map[string]bool{}, map[string]bool{}
	algos := map[string]bool{}
	cutoff := time.Date(b.HorizonYear-b.MigrationYears, 1, 1, 0, 0, 0, 0, time.UTC)
	unknown := map[string]bool{}
	for _, ep := range eps {
		for _, c := range ep.Chain {
			// No claim is made about an algorithm that was not recognized:
			// it is neither "classical" nor "post-quantum" here.
			if !classicalPublicKey(c.PublicKeyAlgorithm) {
				unknown[c.SHA256[:16]+" "+c.Subject] = true
				continue
			}
			algos[fmt.Sprintf("%s-%d", c.PublicKeyAlgorithm, c.KeyBits)] = true
			na, err := time.Parse(time.RFC3339, c.NotAfter)
			switch {
			case c.Role != "leaf":
				ca[c.SHA256[:16]+" "+c.Subject] = true
			case err == nil && na.After(cutoff):
				longLeaf[c.SHA256[:16]+" "+c.Subject] = true
			default:
				leaf[c.SHA256[:16]+" "+c.Subject] = true
			}
		}
	}
	curAlg := joinKeys(algos)
	if len(ca) > 0 {
		plan.Items = append(plan.Items, PlanItem{
			ID: "PQ-AUTH-CA", Priority: "P2", Category: "authentication", Assets: sortedKeys(ca),
			Current: "classical signatures (" + curAlg + ") on CA certificates",
			Target:  "ML-DSA (FIPS 204); SLH-DSA (FIPS 205) for the longest-lived roots",
			Why:     "A CA key outlives the certificates it signs and a forged CA signature breaks every certificate below it. Public CAs do not issue post-quantum certificates yet; for an internal CA the migration can start now.",
			Actions: []string{
				"Inventory every CA you operate and the lifetime of each; plan a post-quantum or hybrid CA for internal PKI first.",
				"For public CAs, follow the CA's announced post-quantum roadmap and make certificate replacement automated (crypto-agility).",
			},
		})
	}
	if len(longLeaf) > 0 {
		plan.Items = append(plan.Items, PlanItem{
			ID: "PQ-AUTH-LONG", Priority: "P2", Category: "authentication", Assets: sortedKeys(longLeaf),
			Current: "classical signatures (" + curAlg + ") on certificates valid beyond " + fmt.Sprint(cutoff.Year()),
			Target:  "ML-DSA (FIPS 204)",
			Why:     "These certificates stay valid into the period where classical signatures are no longer acceptable (NIST IR 8547): they must be reissued before then.",
			Actions: []string{"Shorten their validity so they are replaced during the transition, then reissue with a post-quantum algorithm when your CA offers one."},
		})
	}
	if len(leaf) > 0 {
		plan.Items = append(plan.Items, PlanItem{
			ID: "PQ-AUTH-LEAF", Priority: "P3", Category: "authentication", Assets: sortedKeys(leaf),
			Current: "classical signatures (" + curAlg + ") on short-lived certificates",
			Target:  "ML-DSA (FIPS 204) when available from your CA",
			Why:     fmt.Sprintf("These certificates expire before %d. A signature is checked when the connection is made, so it cannot be recorded now and forged later: unlike key exchange, there is no harvest risk. They move with the next renewals.", cutoff.Year()),
			Actions: []string{"Automate renewal (ACME or equivalent) so that switching algorithm is a configuration change, not a project."},
		})
	}
	if len(unknown) > 0 {
		plan.Items = append(plan.Items, PlanItem{
			ID: "PQ-AUTH-UNKNOWN", Priority: "P4", Category: "authentication", Assets: sortedKeys(unknown),
			Current: "public-key algorithm not recognized by this engine",
			Target:  "to be determined",
			Why:     "The engine makes no claim about an algorithm it does not recognize: it may be post-quantum already, or a legacy one.",
			Actions: []string{"Identify the algorithm of these certificates manually and record it in the inventory."},
		})
	}
	sort.SliceStable(plan.Items, func(i, j int) bool {
		a, c := plan.Items[i], plan.Items[j]
		if a.Priority != c.Priority {
			return a.Priority < c.Priority
		}
		// At equal priority, key establishment first: it is the one that
		// can be compromised retroactively (recorded now, read later).
		if (a.Category == "key-establishment") != (c.Category == "key-establishment") {
			return a.Category == "key-establishment"
		}
		return a.ID < c.ID
	})
	return plan
}

// assumptions states, in the reasoning of a plan item, the inputs that were
// not given by the organisation.
func assumptions(b Basis) string {
	var a []string
	if b.LifetimeAssumed {
		a = append(a, fmt.Sprintf("the data lifetime (%d y) is a default, not stated by the organisation", b.DataLifetimeYears))
	}
	if b.MigrationAssumed {
		a = append(a, fmt.Sprintf("the migration time (%d y) is a default", b.MigrationYears))
	}
	if len(a) == 0 {
		return ""
	}
	return " Assumption: " + joinSorted(a) + "; set data_lifetime_years and migration_years to replace them."
}

func currentKex(groups map[string]bool) string {
	if len(groups) == 0 {
		return "classical key exchange (group not observed: static RSA key exchange, or the default handshake failed)"
	}
	return "classical key exchange (" + joinKeys(groups) + ")"
}

func sorted(s []string) []string {
	out := append([]string(nil), s...)
	sort.Strings(out)
	return out
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func joinKeys(m map[string]bool) string { return joinSorted(sortedKeys(m)) }

func joinSorted(s []string) string {
	s = sorted(s)
	out := ""
	for i, x := range s {
		if i > 0 {
			out += ", "
		}
		out += x
	}
	return out
}
