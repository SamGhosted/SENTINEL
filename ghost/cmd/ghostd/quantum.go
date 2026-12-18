// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/cbom"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/sshaudit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/quantum"
)

// cmdQuantum rates quantum readiness from cbom and sshaudit evidence
// (P9 B1-B3, B7): score per asset with its factors, harvest-now-decrypt-
// later exposure, latest year to start migrating, regressions against a
// previous assessment.
//
//	ghostd quantum -org ACME -cbom cbom.json [-ssh ssh.json] [-data data.json] [-previous prev.json] [-format json|text]
func cmdQuantum(args []string, stdout, stderr io.Writer) int {
	fl := newFlags("quantum", stderr)
	org := fl.String("org", "", "organization")
	cbomPath := fl.String("cbom", "", "cbom evidence (ghost cbom report)")
	sshPath := fl.String("ssh", "", "sshaudit evidence")
	dataPath := fl.String("data", "", "JSON {asset: {lifetime_years, sensitive}} of the data each asset protects")
	prevPath := fl.String("previous", "", "previous assessment (JSON) to detect regressions")
	migration := fl.Int("migration-years", 3, "estimated migration time")
	format := fl.String("format", "text", "text or json")
	usages := fl.String("usages", "", "JSON list of other cryptographic uses (ikev2, wireguard, openvpn, jwt, saml, smime, codesign, dnssec)")
	plan := fl.Bool("plan", false, "print the migration plan (waves, steps in dependency order)")
	if fl.Parse(args) != nil || fl.NArg() != 0 || *org == "" || (*cbomPath == "" && *sshPath == "" && *usages == "") {
		return exitUsage
	}
	var obs []quantum.Observation
	if *cbomPath != "" {
		var r cbom.Report
		if err := readJSON(*cbomPath, &r); err != nil {
			return fail(stderr, err)
		}
		obs = append(obs, quantum.FromCBOM(r.Endpoints)...)
	}
	if *sshPath != "" {
		var r sshaudit.Report
		if err := readJSON(*sshPath, &r); err != nil {
			return fail(stderr, err)
		}
		obs = append(obs, quantum.FromSSH(r.Hosts)...)
	}
	cfg := quantum.Config{Org: *org, Now: time.Now(), MigrationYears: *migration}
	if *dataPath != "" {
		if err := readJSON(*dataPath, &cfg.Data); err != nil {
			return fail(stderr, err)
		}
	}
	if *usages != "" {
		var us []quantum.Usage
		if err := readJSON(*usages, &us); err != nil {
			return fail(stderr, err)
		}
		more, err := quantum.FromUsages(us)
		if err != nil {
			return fail(stderr, err)
		}
		obs = append(obs, more...)
	}
	a := quantum.Assess(cfg, obs)
	var regs []quantum.Regression
	if *prevPath != "" {
		var prev quantum.Assessment
		if err := readJSON(*prevPath, &prev); err != nil {
			return fail(stderr, err)
		}
		regs = quantum.Regressions(prev, a)
	}
	if *plan {
		p := quantum.MigrationPlan(a)
		if *format == "json" {
			b, _ := json.MarshalIndent(p, "", "  ")
			fmt.Fprintln(stdout, string(b))
			return exitOK
		}
		fmt.Fprintf(stdout, "Plan de migration post-quantique de %s\n", p.Org)
		for _, w := range p.Waves {
			fmt.Fprintf(stdout, "\n%s — %s\n", w.Name, w.Why)
			for _, it := range w.Assets {
				fmt.Fprintf(stdout, "  [%s] %s (commencer avant %d)\n", it.Priority, it.Asset, it.StartBy)
				for i, st := range it.Steps {
					fmt.Fprintf(stdout, "    %d. %s\n", i+1, st)
				}
			}
		}
		for _, n := range p.Notes {
			fmt.Fprintln(stdout, "\n"+n)
		}
		return exitOK
	}
	if *format == "json" {
		b, _ := json.MarshalIndent(struct {
			quantum.Assessment
			Regressions []quantum.Regression `json:"regressions,omitempty"`
		}{a, regs}, "", "  ")
		fmt.Fprintln(stdout, string(b))
	} else {
		fmt.Fprintf(stdout, "Préparation quantique de %s : %d/100 ; %d actif(s) exposé(s) à « récolter maintenant, déchiffrer plus tard », %d en retard\n", a.Org, a.Score, a.HarvestExposed, a.Late)
		for _, s := range a.Assets {
			fmt.Fprintf(stdout, "\n[%s] %s : %d/100\n", s.Priority, s.Asset, s.Score)
			for _, f := range s.Factors {
				fmt.Fprintf(stdout, "  %s %d/%d %s\n", f.Name, f.Points, f.Max, f.Detail)
			}
			var by []string
			for _, h := range quantum.Horizons {
				by = append(by, fmt.Sprintf("%s %d → commencer avant %d", h.Name, h.Year, s.MigrateBy[h.Name]))
			}
			fmt.Fprintln(stdout, "  migration : "+strings.Join(by, " ; "))
			for _, ac := range s.Actions {
				fmt.Fprintln(stdout, "  → "+ac)
			}
		}
		for _, r := range regs {
			fmt.Fprintf(stdout, "\nRÉGRESSION %s : %s\n", r.Asset, r.Detail)
		}
	}
	if len(regs) > 0 {
		return 1
	}
	return exitOK
}

func readJSON(path string, v any) error {
	b, err := os.ReadFile(path) // #nosec G304 -- operator-supplied evidence file
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}
