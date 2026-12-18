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
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/ctl"
	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
	"github.com/SamGhosted/SENTINEL/ghost/internal/vuln"
	"github.com/SamGhosted/SENTINEL/ghost/internal/vulnprio"
)

// prioritize ranks the matches with the optional KEV and EPSS files.
func prioritize(rep vuln.Report, kevPath, epssPath, critical, low, worldPath string) (vulnprio.Result, error) {
	var kev *vulnprio.KEV
	var epss *vulnprio.EPSS
	if kevPath != "" {
		raw, err := readCapped(kevPath, vulnprio.MaxKEVBytes)
		if err != nil {
			return vulnprio.Result{}, err
		}
		k, err := vulnprio.ParseKEV(raw)
		if err != nil {
			return vulnprio.Result{}, err
		}
		kev = &k
	}
	if epssPath != "" {
		raw, err := readCapped(epssPath, vulnprio.MaxEPSSBytes)
		if err != nil {
			return vulnprio.Result{}, err
		}
		e, err := vulnprio.ParseEPSS(raw)
		if err != nil {
			return vulnprio.Result{}, err
		}
		epss = &e
	}
	crit := map[string]string{}
	for _, l := range []struct{ list, level string }{{critical, vulnprio.CriticalityHigh}, {low, vulnprio.CriticalityLow}} {
		for _, t := range strings.Split(l.list, ",") {
			if t = strings.TrimSpace(t); t != "" {
				crit[t] = l.level
			}
		}
	}
	var profiles map[string]vulnprio.BusinessProfile
	if worldPath != "" {
		w, err := ctl.LoadWorld(worldPath)
		if err != nil {
			return vulnprio.Result{}, err
		}
		profiles = w.BusinessProfiles()
	}
	return vulnprio.PrioritizeWithProfiles(rep, kev, epss, crit, profiles, time.Now()), nil
}

func readCapped(path string, max int64) ([]byte, error) {
	f, err := os.Open(path) // #nosec G304 -- the operator's file
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, fmt.Errorf("%s: larger than %d bytes", path, max)
	}
	return b, nil
}

func prioritiesText(r vulnprio.Result) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "Priorities (%s), %d weakness(es)\n", r.Format, len(r.Items))
	fr := r.Freshness
	fmt.Fprintf(&sb, "  intelligence: KEV %s (%d day(s) old), EPSS %d day(s) old", orDash(fr.KEVVersion), fr.KEVAgeDays, fr.EPSSAgeDays)
	if fr.Stale {
		sb.WriteString(" — STALE OR MISSING: confidence lowered")
	}
	sb.WriteString("\n")
	for _, n := range fr.Notes {
		fmt.Fprintf(&sb, "  ! %s\n", n)
	}
	for _, it := range r.Items {
		epss := "-"
		if it.EPSS >= 0 {
			epss = fmt.Sprintf("%.1f%%", it.EPSS*100)
		}
		fmt.Fprintf(&sb, "  %s %-16s %4.1f  EPSS %-6s %-22s %s  %s %s  [%s]\n", it.Priority, it.CVE, it.CVSS, epss, it.Status,
			it.Component.Target, it.Component.Product, it.Component.Version, it.Confidence)
		if it.BRiskBand != "" {
			fmt.Fprintf(&sb, "       %s — %s\n", vulnprio.BusinessRiskLabel(it.BRisk, it.BRiskBand), it.BRiskNote)
		}
		fmt.Fprintf(&sb, "       %s\n       -> %s\n", strings.Join(it.Reasons, "; "), it.Recommendation)
	}
	for _, l := range r.Limits {
		fmt.Fprintf(&sb, "  - %s\n", l)
	}
	return sb.String()
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// cmdVuln correlates a network map or host audit evidence with an OFFLINE CVE
// data set (docs/ghost/CORRELATION-CVE.md). It reads two files and writes a
// file or standard output: no network access, nothing is downloaded.
func cmdVuln(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := newFlags("vuln", stderr)
	data := fs.String("data", "", "CVE data set `file` (ghost.cvedata.v1), supplied offline (required)")
	in := fs.String("in", "", "evidence `file`: a ghost.netmap.v1 or ghost.hostaudit.v1 document; - for standard input (required)")
	format := fs.String("format", "text", "output `format`: text, json (correlation evidence), findings, priorities or priorities-json")
	kevPath := fs.String("kev", "", "CISA KEV catalogue `file` (JSON), supplied offline: weaknesses exploited in the wild")
	epssPath := fs.String("epss", "", "FIRST EPSS scores `file` (CSV, plain or gzip), supplied offline")
	critical := fs.String("critical", "", "comma-separated `targets` of high criticality (domain controller, production, medical or industrial)")
	low := fs.String("low", "", "comma-separated `targets` of low criticality (lab, test)")
	worldPath := fs.String("world", "", "world.json `file`: reads each asset's business profile (criticality, data class) for the business-risk score (E31)")
	out := fs.String("out", "", "write to this `file` (created, mode 0600); default standard output")
	if fs.Parse(args) != nil || fs.NArg() != 0 || *data == "" || *in == "" {
		return exitUsage
	}
	switch *format {
	case "text", "json", "findings", "priorities", "priorities-json":
	default:
		fmt.Fprintf(stderr, "unknown format %q (text, json, findings, priorities or priorities-json)\n", *format)
		return exitUsage
	}
	ds, err := os.ReadFile(*data) // #nosec G304 -- the operator's file
	if err != nil {
		return fail(stderr, err)
	}
	ev, err := readInput(*in, stdin)
	if err != nil {
		return fail(stderr, err)
	}
	evidence, rep, err := vuln.Analyze(ds, ev)
	if err != nil {
		return fail(stderr, err)
	}
	var b []byte
	switch *format {
	case "priorities", "priorities-json":
		res, err := prioritize(rep, *kevPath, *epssPath, *critical, *low, *worldPath)
		if err != nil {
			return fail(stderr, err)
		}
		if *format == "priorities-json" {
			if b, err = json.MarshalIndent(res, "", "  "); err != nil {
				return fail(stderr, err)
			}
		} else {
			b = []byte(prioritiesText(res))
		}
	case "json":
		b = evidence
	case "text":
		var sb strings.Builder
		fmt.Fprintf(&sb, "CVE correlation (%s): %d component(s) checked, %d match(es), complete: %v\n", rep.Format, rep.Components, len(rep.Matches), rep.Complete)
		for _, m := range rep.Matches {
			fmt.Fprintf(&sb, "  %-16s %4.1f  %s  %s %s\n", m.CVE, m.CVSS, m.Component.Target, m.Component.Product, m.Component.Version)
		}
		for _, l := range rep.Limits {
			fmt.Fprintf(&sb, "  - %s\n", l)
		}
		b = []byte(sb.String())
	default:
		batch, err := vuln.Findings(evidence)
		if err != nil {
			return fail(stderr, err)
		}
		basis := sha256.Sum256([]byte("ghost.vuln.demand\x00" + rep.DatasetSHA))
		set, err := finding.NewSet(finding.Source{
			Engine: vuln.Name, Technique: vuln.Technique, Targets: []string{"correlation"}, Basis: hex.EncodeToString(basis[:]),
		}, batch)
		if err != nil {
			return fail(stderr, err)
		}
		if b, err = set.Marshal(); err != nil {
			return fail(stderr, err)
		}
	}
	if err := emit(*out, b, stdout); err != nil {
		return fail(stderr, err)
	}
	return exitOK
}
