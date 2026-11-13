package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
	"github.com/SamGhosted/SENTINEL/ghost/internal/vuln"
)

// cmdVuln correlates a network map or host audit evidence with an OFFLINE CVE
// data set (docs/ghost/CORRELATION-CVE.md). It reads two files and writes a
// file or standard output: no network access, nothing is downloaded.
func cmdVuln(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := newFlags("vuln", stderr)
	data := fs.String("data", "", "CVE data set `file` (ghost.cvedata.v1), supplied offline (required)")
	in := fs.String("in", "", "evidence `file`: a ghost.netmap.v1 or ghost.hostaudit.v1 document; - for standard input (required)")
	format := fs.String("format", "text", "output `format`: text, json (correlation evidence) or findings")
	out := fs.String("out", "", "write to this `file` (created, mode 0600); default standard output")
	if fs.Parse(args) != nil || fs.NArg() != 0 || *data == "" || *in == "" {
		return exitUsage
	}
	if *format != "text" && *format != "json" && *format != "findings" {
		fmt.Fprintf(stderr, "unknown format %q (text, json or findings)\n", *format)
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
