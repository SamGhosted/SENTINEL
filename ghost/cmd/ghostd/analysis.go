package main

import (
	"fmt"
	"io"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/attackpath"
	"github.com/SamGhosted/SENTINEL/ghost/internal/idgraph"
)

// cmdIdgraph analyses a client-provided identity snapshot (offline): it finds
// the privilege-escalation paths to critical assets and the relations worth
// cutting. It reads a file (or standard input) and writes a file (or standard
// output); nothing is sent anywhere.
func cmdIdgraph(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := newFlags("idgraph", stderr)
	in := fs.String("in", "", "identity snapshot `file` (json, idgraph export); - for standard input")
	format := fs.String("format", "text", "output `format`: text or json")
	out := fs.String("out", "", "write to this `file` (created, mode 0600); default standard output")
	if fs.Parse(args) != nil || fs.NArg() != 0 {
		return exitUsage
	}
	raw, err := readSource(*in, stdin)
	if err != nil {
		return fail(stderr, err)
	}
	exp, err := idgraph.ParseExport(raw)
	if err != nil {
		return fail(stderr, err)
	}
	rep := idgraph.Analyze(exp, time.Now().UTC())
	var b []byte
	switch *format {
	case "json":
		if b, err = rep.Marshal(); err != nil {
			return fail(stderr, err)
		}
	case "text":
		b = []byte(idgraphText(rep))
	default:
		fmt.Fprintf(stderr, "unknown format %q (text or json)\n", *format)
		return exitUsage
	}
	if err := emit(*out, b, stdout); err != nil {
		return fail(stderr, err)
	}
	return exitOK
}

func idgraphText(rep idgraph.Report) string {
	var b []byte
	w := func(f string, a ...any) { b = append(b, []byte(fmt.Sprintf(f, a...))...) }
	w("Identity graph: %d principals, %d assets, %d edges; %d entry, %d critical asset(s)\n",
		rep.Stats.Principals, rep.Stats.Assets, rep.Stats.Edges, rep.Stats.Entries, rep.Stats.Critical)
	w("%d escalation path(s) to a critical asset (%d reachable pair(s))\n", len(rep.Paths), rep.Stats.ReachablePairs)
	for i, p := range rep.Paths {
		if i >= 20 {
			w("  … %d more\n", len(rep.Paths)-20)
			break
		}
		w("  %s => %s (%d step(s))\n", p.Entry, p.Asset, len(p.Steps))
	}
	if len(rep.Recommendations) > 0 {
		w("Recommended cuts (relations on the most paths):\n")
		for i, r := range rep.Recommendations {
			if i >= 10 {
				break
			}
			w("  %s -> %s [%s] on %d/%d path(s)\n", r.Edge.From, r.Edge.To, r.Edge.Kind, r.PathsCovered, r.TotalPaths)
		}
	}
	return string(b)
}

// cmdAttackpath composes exposure findings and an identity snapshot into
// hypothesised attack paths toward critical assets (offline).
func cmdAttackpath(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := newFlags("attackpath", stderr)
	in := fs.String("in", "", "input `file` (json: findings + idgraph + bindings); - for standard input")
	format := fs.String("format", "text", "output `format`: text or json")
	out := fs.String("out", "", "write to this `file` (created, mode 0600); default standard output")
	if fs.Parse(args) != nil || fs.NArg() != 0 {
		return exitUsage
	}
	raw, err := readSource(*in, stdin)
	if err != nil {
		return fail(stderr, err)
	}
	parsed, err := attackpath.Parse(raw)
	if err != nil {
		return fail(stderr, err)
	}
	rep := attackpath.Analyze(parsed, time.Now().UTC())
	var b []byte
	switch *format {
	case "json":
		if b, err = rep.Marshal(); err != nil {
			return fail(stderr, err)
		}
	case "text":
		b = []byte(attackpathText(rep))
	default:
		fmt.Fprintf(stderr, "unknown format %q (text or json)\n", *format)
		return exitUsage
	}
	if err := emit(*out, b, stdout); err != nil {
		return fail(stderr, err)
	}
	return exitOK
}

func attackpathText(rep attackpath.Report) string {
	var b []byte
	w := func(f string, a ...any) { b = append(b, []byte(fmt.Sprintf(f, a...))...) }
	w("Attack-path analysis: %d scenario(s) toward %d critical asset(s) (hypotheses, not proven)\n",
		rep.Stats.Scenarios, rep.Stats.CriticalAssets)
	for i, s := range rep.Scenarios {
		if i >= 20 {
			w("  … %d more\n", len(rep.Scenarios)-20)
			break
		}
		w("  #%d score %d: %s => %s (%d step(s)) via %s\n", s.Rank, s.Score, s.Principal, s.Asset, len(s.Steps), s.Entry.Rule)
	}
	return string(b)
}
