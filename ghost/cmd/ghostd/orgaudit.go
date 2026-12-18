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

	"github.com/SamGhosted/SENTINEL/ghost/internal/orgaudit"
)

var answerFR = map[string]string{orgaudit.Yes: "oui", orgaudit.Partial: "partiel", orgaudit.No: "non", orgaudit.NA: "sans objet", orgaudit.Unknown: "sans réponse"}

// cmdOrgaudit is the organisational review (docs/ghost/AUDIT-ORGANISATIONNEL.md).
//
//	ghostd orgaudit -template -org NAME [-out FILE]
//	ghostd orgaudit -in ANSWERS.json [-format text|json|findings] [-out FILE]
func cmdOrgaudit(args []string, stdout, stderr io.Writer) int {
	fs := newFlags("orgaudit", stderr)
	tmpl := fs.Bool("template", false, "write an answers file to fill in")
	org := fs.String("org", "", "with -template: the organisation's name")
	in := fs.String("in", "", "answers `file` (ghost.orgaudit.answers.v1)")
	format := fs.String("format", "text", "text (French), json or findings")
	out := fs.String("out", "", "write to this `file`")
	if fs.Parse(args) != nil || (*tmpl == (*in != "")) || (*tmpl && *org == "") {
		fs.Usage()
		return exitUsage
	}
	if *tmpl {
		b, _ := json.MarshalIndent(orgaudit.Template(*org), "", "  ")
		var guide strings.Builder
		for _, q := range orgaudit.Questions() {
			fmt.Fprintf(&guide, "%s [%s] %s\n", q.ID, q.Domain, q.Text)
		}
		fmt.Fprint(stderr, guide.String())
		return writeOut(*out, string(b)+"\n", stdout, stderr)
	}
	raw, err := os.ReadFile(*in)
	if err != nil {
		return fail(stderr, err)
	}
	r, err := orgaudit.Evaluate(raw)
	if err != nil {
		return fail(stderr, err)
	}
	switch *format {
	case "json":
		b, _ := json.MarshalIndent(r, "", "  ")
		return writeOut(*out, string(b)+"\n", stdout, stderr)
	case "findings":
		f, err := orgaudit.Findings(r)
		if err != nil {
			return fail(stderr, err)
		}
		return writeSet(*out, orgaudit.Engine, orgaudit.Technique, []string{"org:" + orgaudit.Slug(r.Organisation)}, []string{r.AnswersSHA}, f, stdout, stderr)
	case "text":
		var b strings.Builder
		w := func(f string, a ...any) { fmt.Fprintf(&b, f, a...) }
		w("GHOST — revue organisationnelle : %s (%s)\n", r.Organisation, r.Date)
		w("Maturité globale : %d/100 — %d sans réponse, %d déclaré(s) sans preuve\n\n", r.Score, r.Unanswered, r.Declared)
		for _, d := range r.Domains {
			w("  %-14s %3d/100  (%d écart(s))\n", d.Domain, d.Score, d.Gaps)
		}
		w("\nÉCARTS\n")
		for _, x := range r.Results {
			if !x.Gap {
				continue
			}
			w("\n• [%s] %s (%s) — réponse : %s\n  Risque : %s\n  À faire : %s\n  Référence : %s\n",
				levelFR[confauditLevel(x.Level)], x.Title, x.ID, answerFR[x.Answer], x.Risk, x.Remediation, strings.Join(x.Refs, " ; "))
		}
		return writeOut(*out, b.String(), stdout, stderr)
	}
	return exitUsage
}
