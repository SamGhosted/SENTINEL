// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package catalog_test

import (
	"sort"
	"testing"

	"github.com/SamGhosted/SENTINEL/ghost/internal/catalog"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/active"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/cbom"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/dbaudit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/detectcheck"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/discovery"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/fingerprint"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/investigate"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/ldapaudit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/passive"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/remediate"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/smbaudit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/snmpaudit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/sshaudit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/udpdiscovery"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/webcheck"
	"github.com/SamGhosted/SENTINEL/ghost/internal/hostaudit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/idgraph"
	"github.com/SamGhosted/SENTINEL/ghost/internal/netmap"
	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
	"github.com/SamGhosted/SENTINEL/ghost/internal/vuln"
)

func TestBuiltinValidatesSortedUnique(t *testing.T) {
	c := catalog.Catalog()
	if err := catalog.Validate(c); err != nil {
		t.Fatalf("built-in catalogue invalid: %v", err)
	}
	if len(c) < 20 {
		t.Fatalf("catalogue unexpectedly small: %d", len(c))
	}
	if !sort.SliceIsSorted(c, func(i, j int) bool { return c[i].ID < c[j].ID }) {
		t.Fatal("catalogue not sorted by id")
	}
}

func TestValidateRejects(t *testing.T) {
	good := catalog.Catalog()[0]
	bad := func(mut func(t *catalog.Technique)) []catalog.Technique {
		t := good
		mut(&t)
		return []catalog.Technique{t}
	}
	cases := map[string][]catalog.Technique{
		"bad id":         bad(func(t *catalog.Technique) { t.ID = "Bad ID" }),
		"unknown domain": bad(func(t *catalog.Technique) { t.Domain = "weather" }),
		"no refs":        bad(func(t *catalog.Technique) { t.Refs = nil }),
		"bad attck":      bad(func(t *catalog.Technique) { t.Refs = []catalog.Ref{{catalog.FrameworkATTCK, "X99"}} }),
		"bad wstg":       bad(func(t *catalog.Technique) { t.Refs = []catalog.Ref{{catalog.FrameworkWSTG, "WSTG-1"}} }),
		"bad ptes":       bad(func(t *catalog.Technique) { t.Refs = []catalog.Ref{{catalog.FrameworkPTES, "lunch"}} }),
	}
	for name, ts := range cases {
		if err := catalog.Validate(ts); err == nil {
			t.Fatalf("accepted invalid catalogue: %s", name)
		}
	}
	// A duplicate id across two entries.
	dup := []catalog.Technique{good, good}
	if err := catalog.Validate(dup); err == nil {
		t.Fatal("accepted duplicate id")
	}
}

func TestCoverageMath(t *testing.T) {
	c := catalog.Catalog()
	r := catalog.Coverage(c)
	if r.Overall.Total != len(c) || r.Overall.Covered+r.Overall.Gaps != r.Overall.Total {
		t.Fatalf("overall: %+v (n=%d)", r.Overall, len(c))
	}
	// Covered count matches entries carrying an engine, and both lists agree.
	covered := 0
	for _, x := range c {
		if x.Covered() {
			covered++
		}
	}
	if r.Overall.Covered != covered || len(r.Covered) != covered || len(r.Gaps) != len(c)-covered {
		t.Fatalf("covered=%d report=%+v lists=%d/%d", covered, r.Overall, len(r.Covered), len(r.Gaps))
	}
	// Per-domain totals sum back to the overall total.
	sum := 0
	for _, d := range r.ByDomain {
		sum += d.Total
	}
	if sum != r.Overall.Total {
		t.Fatalf("by-domain total %d != overall %d", sum, r.Overall.Total)
	}
	// Deterministic bytes.
	a, _ := r.Marshal()
	b, _ := catalog.Coverage(catalog.Catalog()).Marshal()
	if string(a) != string(b) {
		t.Fatal("coverage map is not deterministic")
	}
}

// TestCoveredEntriesAreReal cross-checks every "covered" catalogue entry against
// the engines' real Name/Technique constants: the catalogue cannot claim
// coverage an engine does not actually provide.
func TestCoveredEntriesAreReal(t *testing.T) {
	real := map[[2]string]bool{}
	addCatalog := func(name string, cat map[string]policy.TechniqueInfo) {
		for tech := range cat {
			real[[2]string{name, tech}] = true
		}
	}
	addCatalog(cbom.Name, cbom.Catalog())
	addCatalog(discovery.Name, discovery.Catalog())
	addCatalog(fingerprint.Name, fingerprint.Catalog())
	addCatalog(active.Name, active.Catalog())
	addCatalog(investigate.Name, investigate.Catalog())
	addCatalog(remediate.Name, remediate.Catalog())
	addCatalog(detectcheck.Name, detectcheck.Catalog())
	addCatalog(sshaudit.Name, sshaudit.Catalog())
	addCatalog(ldapaudit.Name, ldapaudit.Catalog())
	addCatalog(smbaudit.Name, smbaudit.Catalog())
	addCatalog(dbaudit.Name, dbaudit.Catalog())
	addCatalog(snmpaudit.Name, snmpaudit.Catalog())
	addCatalog(udpdiscovery.Name, udpdiscovery.Catalog())
	addCatalog(webcheck.Name, webcheck.Catalog())
	for _, tech := range []string{passive.TechDNS, passive.TechHeaders, passive.TechCert} {
		real[[2]string{passive.Name, tech}] = true
	}
	real[[2]string{idgraph.Engine, idgraph.Technique}] = true
	real[[2]string{hostaudit.Name, hostaudit.Technique}] = true
	real[[2]string{netmap.Name, netmap.Technique}] = true
	real[[2]string{vuln.Name, vuln.Technique}] = true

	for _, x := range catalog.Catalog() {
		if !x.Covered() {
			continue
		}
		if !real[[2]string{x.Engine, x.EngineTechnique}] {
			t.Fatalf("catalogue entry %q claims %s/%s, which no engine provides", x.ID, x.Engine, x.EngineTechnique)
		}
	}
}
