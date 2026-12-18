// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Command ghost-gouvernance drafts governance documents from GHOST's
// assessments (docs/ghost/GOUVERNANCE.md):
//
//	ghost-gouvernance soa   -org NAME [-answers A.json] [-config E.json,..] [-decisions D.json] [-capabilities "GHOST Blue=8.15,8.16;..."] [-format md|csv] [-out FILE]
//	ghost-gouvernance pssi  -org NAME [-answers A.json] [-out FILE]
//	ghost-gouvernance ebios -org NAME [-answers A.json] [-sets S.json,..] [-out FILE]
//
// It reads files only: no network, nothing changed anywhere.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/confaudit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
	"github.com/SamGhosted/SENTINEL/ghost/internal/gouvernance"
	"github.com/SamGhosted/SENTINEL/ghost/internal/orgaudit"
)

func main() { os.Exit(run(os.Args[1:], time.Now, os.Stdout, os.Stderr)) }

func list(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func run(args []string, now func() time.Time, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: ghost-gouvernance soa|pssi|ebios -org NAME ...")
		return 2
	}
	cmd := args[0]
	fs := flag.NewFlagSet("ghost-gouvernance "+cmd, flag.ContinueOnError)
	fs.SetOutput(stderr)
	orgName := fs.String("org", "", "organisation name")
	answers := fs.String("answers", "", "organisational answers (ghost.orgaudit.answers.v1)")
	config := fs.String("config", "", "collector exports (ghost.confcollect.v1), comma-separated")
	sets := fs.String("sets", "", "findings sets, comma-separated")
	decisions := fs.String("decisions", "", "applicability decisions (ghost.soa.decisions.v1)")
	caps := fs.String("capabilities", "", `tools in place and the controls they support: "name=8.15,8.16;name2=5.24"`)
	format := fs.String("format", "md", "md or csv (soa)")
	out := fs.String("out", "", "write to this `file`")
	if fs.Parse(args[1:]) != nil || *orgName == "" {
		fs.Usage()
		return 2
	}
	fail := func(err error) int { fmt.Fprintln(stderr, "error:", err); return 1 }
	var org *orgaudit.Report
	if *answers != "" {
		raw, err := os.ReadFile(*answers) // #nosec G703 -- file named by the operator on the command line or in the configuration
		if err != nil {
			return fail(err)
		}
		r, err := orgaudit.Evaluate(raw)
		if err != nil {
			return fail(err)
		}
		org = &r
	}
	var doc string
	switch cmd {
	case "pssi":
		doc = gouvernance.PSSI(*orgName, org, now())
	case "ebios":
		var fsAll []finding.Finding
		for _, f := range list(*sets) {
			raw, err := os.ReadFile(f) // #nosec G304 -- file named by the operator on the command line or in the configuration
			if err != nil {
				return fail(err)
			}
			s, err := finding.ParseSet(raw)
			if err != nil {
				return fail(fmt.Errorf("%s: %w", f, err))
			}
			fsAll = append(fsAll, s.Findings...)
		}
		doc = gouvernance.EBIOS(*orgName, org, fsAll, now())
	case "soa":
		in := gouvernance.Inputs{Organisation: *orgName, Org: org, Capabilities: map[string][]string{}}
		for _, f := range list(*config) {
			raw, err := os.ReadFile(f) // #nosec G304 -- file named by the operator on the command line or in the configuration
			if err != nil {
				return fail(err)
			}
			r, err := confaudit.Audit(raw)
			if err != nil {
				return fail(err)
			}
			in.Config = append(in.Config, r)
		}
		if *decisions != "" {
			raw, err := os.ReadFile(*decisions) // #nosec G703 -- file named by the operator on the command line or in the configuration
			if err != nil {
				return fail(err)
			}
			d, err := gouvernance.ParseDecisions(raw)
			if err != nil {
				return fail(err)
			}
			in.Decisions = &d
		}
		for _, part := range strings.Split(*caps, ";") {
			if strings.TrimSpace(part) == "" {
				continue
			}
			name, ids, ok := strings.Cut(part, "=")
			if !ok || strings.TrimSpace(name) == "" {
				return fail(errors.New(`-capabilities: "name=8.15,8.16;..." expected`))
			}
			in.Capabilities[strings.TrimSpace(name)] = list(ids)
		}
		s, err := gouvernance.BuildSoA(in)
		if err != nil {
			return fail(err)
		}
		if *format == "csv" {
			doc = s.CSV()
		} else {
			doc = s.Markdown()
		}
	default:
		fmt.Fprintln(stderr, "usage: ghost-gouvernance soa|pssi|ebios -org NAME ...")
		return 2
	}
	if *out == "" {
		fmt.Fprint(stdout, doc)
		return 0
	}
	if err := os.WriteFile(*out, []byte(doc), 0o600); err != nil { // #nosec G703 -- file named by the operator on the command line or in the configuration
		return fail(err)
	}
	return 0
}
