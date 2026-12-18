// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"github.com/SamGhosted/SENTINEL/ghost/internal/confaudit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
	"github.com/SamGhosted/SENTINEL/ghost/internal/orgaudit"
)

// cmdConfaudit is the configuration audit (docs/ghost/AUDIT-CONFIGURATION.md):
// offline analysis of the exports written by GHOST's read-only collectors.
//
//	ghostd confaudit -in EXPORT.json[,EXPORT2.json] [-format text|json|findings] [-out FILE]
//	ghostd confaudit -list [-platform P]
func cmdConfaudit(args []string, stdout, stderr io.Writer) int {
	fs := newFlags("confaudit", stderr)
	in := fs.String("in", "", "collector exports (ghost.confcollect.v1), comma-separated")
	format := fs.String("format", "text", "text (plain French), json or findings")
	out := fs.String("out", "", "write to this `file`")
	list := fs.Bool("list", false, "list the checks instead of auditing")
	platform := fs.String("platform", "", "with -list: linux, ad, windows, aws, azure, mikrotik, pfsense, cisco-ios, fortigate, nginx or postgresql")
	if fs.Parse(args) != nil || (*in == "" && !*list) {
		fs.Usage()
		return exitUsage
	}
	var b strings.Builder
	if *list {
		for _, c := range confaudit.Checks(*platform) {
			fmt.Fprintf(&b, "%-28s %-8s %-8s %s — %s\n", c.ID, c.Platform, c.Level, c.TitleFR, strings.Join(c.Refs, " ; "))
		}
		return writeOut(*out, b.String(), stdout, stderr)
	}
	var reports []confaudit.Report
	for _, f := range strings.Split(*in, ",") {
		raw, err := os.ReadFile(strings.TrimSpace(f))
		if err != nil {
			return fail(stderr, err)
		}
		r, err := confaudit.Audit(raw)
		if err != nil {
			return fail(stderr, fmt.Errorf("%s: %w", f, err))
		}
		reports = append(reports, r)
	}
	switch *format {
	case "json":
		j, _ := json.MarshalIndent(reports, "", "  ")
		return writeOut(*out, string(j)+"\n", stdout, stderr)
	case "findings":
		var all []finding.Finding
		var targets, shas []string
		for _, r := range reports {
			fs, err := confaudit.Findings(r)
			if err != nil {
				return fail(stderr, err)
			}
			all = append(all, fs...)
			targets = append(targets, r.Platform+":"+r.Host)
			shas = append(shas, r.ExportSHA)
		}
		return writeSet(*out, confaudit.Engine, confaudit.Technique, targets, shas, all, stdout, stderr)
	case "text":
		for _, r := range reports {
			b.WriteString(confauditText(r))
		}
		return writeOut(*out, b.String(), stdout, stderr)
	}
	return exitUsage
}

// writeSet writes a findings set (the input of "ghostd report" and
// "ghostd cabinet build"). Basis is the digest of the inputs analysed.
func writeSet(out, engine, technique string, targets, inputs []string, fs []finding.Finding, stdout, stderr io.Writer) int {
	sort.Strings(targets)
	sort.Strings(inputs)
	basis := sha256.Sum256([]byte(engine + "\x00" + strings.Join(inputs, "\x00")))
	set, err := finding.NewSet(finding.Source{Engine: engine, Technique: technique, Targets: targets, Basis: hex.EncodeToString(basis[:])},
		finding.Batch{Findings: fs, Complete: true})
	if err != nil {
		return fail(stderr, err)
	}
	b, err := set.Marshal()
	if err != nil {
		return fail(stderr, err)
	}
	return writeOut(out, string(b)+"\n", stdout, stderr)
}

func writeOut(path, s string, stdout, stderr io.Writer) int {
	if path == "" {
		_, _ = io.WriteString(stdout, s)
		return exitOK
	}
	if err := os.WriteFile(path, []byte(s), 0o600); err != nil { // #nosec G703 -- file named by the operator on the command line or in the configuration
		return fail(stderr, err)
	}
	return exitOK
}

var levelFR = map[confaudit.Level]string{confaudit.Critical: "CRITIQUE", confaudit.High: "ÉLEVÉ", confaudit.Medium: "MOYEN", confaudit.Low: "FAIBLE"}

func levelRank(l confaudit.Level) int {
	return map[confaudit.Level]int{confaudit.Critical: 0, confaudit.High: 1, confaudit.Medium: 2, confaudit.Low: 3}[l]
}

func confauditText(r confaudit.Report) string {
	var b strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&b, f, a...) }
	w("GHOST — audit de configuration : %s (%s), relevé du %s\n", r.Host, r.Platform, r.CollectedAt)
	w("Note de conformité : %d/100 — %d conforme(s), %d non conforme(s), %d non évalué(s), %d sans objet\n\n",
		r.Score, r.Counts[confaudit.Pass], r.Counts[confaudit.Fail], r.Counts[confaudit.Unknown], r.Counts[confaudit.NotApplicable])
	fails := []confaudit.Result{}
	for _, x := range r.Results {
		if x.Status == confaudit.Fail {
			fails = append(fails, x)
		}
	}
	sort.SliceStable(fails, func(i, j int) bool { return levelRank(fails[i].Level) < levelRank(fails[j].Level) })
	w("NON CONFORME : %d\n", len(fails))
	for _, x := range fails {
		w("\n• [%s] %s (%s)\n", levelFR[x.Level], x.TitleFR, x.ID)
		w("  Constaté : %s\n", x.Observed)
		w("  Risque : %s\n", x.Risk)
		w("  À faire : %s\n", x.Remediation)
		w("  Référence : %s\n", strings.Join(x.Refs, " ; "))
	}
	var unk []string
	for _, x := range r.Results {
		if x.Status == confaudit.Unknown {
			unk = append(unk, x.ID)
		}
	}
	if len(unk) > 0 {
		w("\nNON ÉVALUÉ (donnée absente du relevé, jamais considéré comme conforme) : %s\n", strings.Join(unk, ", "))
	}
	w("\n")
	return b.String()
}

func confauditLevel(l orgaudit.Level) confaudit.Level { return confaudit.Level(l) }
