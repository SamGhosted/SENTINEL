package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/catalog"
	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
	"github.com/SamGhosted/SENTINEL/ghost/internal/report"
)

// cmdReport builds a client report (R1) from an exported findings set. It is
// offline: it reads a file (or standard input) and writes a file (or standard
// output); nothing is sent anywhere. The report carries the methodology
// coverage map (R2) so the reader sees what the assessment did and did not
// cover.
func cmdReport(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := newFlags("report", stderr)
	in := fs.String("in", "", "findings set `file` (json, as \"findings export -format json\" writes); - for standard input")
	format := fs.String("format", "markdown", "output `format`: markdown or json")
	out := fs.String("out", "", "write to this `file` (created, mode 0600); default standard output")
	title := fs.String("title", "", "report `title`")
	scope := fs.String("scope", "", "scope `description` (what was assessed)")
	if fs.Parse(args) != nil || fs.NArg() != 0 {
		return exitUsage
	}
	raw, err := readSource(*in, stdin)
	if err != nil {
		return fail(stderr, err)
	}
	var set finding.Set
	if err := json.Unmarshal(raw, &set); err != nil {
		return fail(stderr, fmt.Errorf("not a findings set (expected the json of \"findings export\"): %w", err))
	}
	cov := catalog.Coverage(catalog.Catalog())
	rep, err := report.Build(report.Options{
		Title: *title, Scope: *scope, GeneratedAt: time.Now().UTC(),
		Findings: set.Findings, Coverage: &cov,
	})
	if err != nil {
		return fail(stderr, err)
	}
	var b []byte
	switch *format {
	case "markdown":
		b = []byte(rep.RenderMarkdown())
	case "json":
		if b, err = rep.Marshal(); err != nil {
			return fail(stderr, err)
		}
	default:
		fmt.Fprintf(stderr, "unknown format %q (markdown or json)\n", *format)
		return exitUsage
	}
	if err := emit(*out, b, stdout); err != nil {
		return fail(stderr, err)
	}
	return exitOK
}

// cmdCoverage prints the methodology coverage map (R2): how much of the
// technique catalogue a GHOST engine performs today, by domain. Offline, no
// instance needed.
func cmdCoverage(args []string, stdout, stderr io.Writer) int {
	fs := newFlags("coverage", stderr)
	format := fs.String("format", "text", "output `format`: text or json")
	if fs.Parse(args) != nil || fs.NArg() != 0 {
		return exitUsage
	}
	cov := catalog.Coverage(catalog.Catalog())
	switch *format {
	case "json":
		b, err := cov.Marshal()
		if err != nil {
			return fail(stderr, err)
		}
		_, _ = stdout.Write(b)
		_, _ = stdout.Write([]byte("\n"))
	case "text":
		fmt.Fprintf(stdout, "Methodology coverage: %d/%d techniques covered, %d gap(s)\n\n",
			cov.Overall.Covered, cov.Overall.Total, cov.Overall.Gaps)
		domains := make([]string, 0, len(cov.ByDomain))
		for d := range cov.ByDomain {
			domains = append(domains, d)
		}
		sort.Strings(domains)
		for _, d := range domains {
			c := cov.ByDomain[d]
			fmt.Fprintf(stdout, "  %-16s %d/%d\n", d, c.Covered, c.Total)
		}
	default:
		fmt.Fprintf(stderr, "unknown format %q (text or json)\n", *format)
		return exitUsage
	}
	return exitOK
}

// readSource reads from a file, or from stdin when the path is empty or "-".
func readSource(path string, stdin io.Reader) ([]byte, error) {
	if path == "" || path == "-" {
		return io.ReadAll(stdin)
	}
	return os.ReadFile(path) // #nosec G304 -- the operator's own file path
}
