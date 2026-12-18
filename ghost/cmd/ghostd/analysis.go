// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/attackpath"
	"github.com/SamGhosted/SENTINEL/ghost/internal/idacquire"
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

// cmdIdacquire normalises a client-provided identity inventory into an
// idgraph.Export (offline, read-only). It reads one or more inventory files —
// an Active Directory style export (-ad), a cloud IAM export (-cloud), a
// container service-account export (-k8s) — maps them onto the identity-graph
// model, and writes the combined export. It opens no directory, no cloud
// tenant and no network connection, and holds no credential: it only parses
// bytes the client already exported. The JSON output feeds "ghostd idgraph"
// (or "ghostd attackpath") unchanged, so collection and analysis stay
// separate. At most one source may be "-" (standard input).
func cmdIdacquire(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := newFlags("idacquire", stderr)
	ad := fs.String("ad", "", "Active Directory style inventory `file` (ghost.idacquire.ad.v1); - for standard input")
	cloud := fs.String("cloud", "", "cloud IAM inventory `file` (ghost.idacquire.cloud.v1); - for standard input")
	k8s := fs.String("k8s", "", "container service-account inventory `file` (ghost.idacquire.k8s.v1); - for standard input")
	format := fs.String("format", "json", "output `format`: json (an idgraph export) or text")
	out := fs.String("out", "", "write to this `file` (created, mode 0600); default standard output")
	if fs.Parse(args) != nil || fs.NArg() != 0 {
		return exitUsage
	}
	if *format != "json" && *format != "text" {
		fmt.Fprintf(stderr, "unknown format %q (json or text)\n", *format)
		return exitUsage
	}

	// Collect the sources named, reading at most one standard-input source so a
	// pipe is never read twice.
	type spec struct {
		path string
		make func([]byte) idacquire.Source
	}
	specs := []spec{
		{*ad, func(b []byte) idacquire.Source { return idacquire.ADSource{Data: b} }},
		{*cloud, func(b []byte) idacquire.Source { return idacquire.CloudSource{Data: b} }},
		{*k8s, func(b []byte) idacquire.Source { return idacquire.KubeSource{Data: b} }},
	}
	var sources []idacquire.Source
	stdinUsed := false
	for _, s := range specs {
		if s.path == "" {
			continue
		}
		if s.path == "-" {
			if stdinUsed {
				return fail(stderr, errors.New("idacquire: only one source can be - (standard input)"))
			}
			stdinUsed = true
		}
		raw, err := readSource(s.path, stdin)
		if err != nil {
			return fail(stderr, err)
		}
		sources = append(sources, s.make(raw))
	}
	if len(sources) == 0 {
		fmt.Fprintln(stderr, "idacquire needs at least one of -ad, -cloud or -k8s (a file, or - for standard input)")
		return exitUsage
	}

	exp, err := idacquire.Combine(context.Background(), sources...)
	if err != nil {
		return fail(stderr, err)
	}
	var b []byte
	switch *format {
	case "json":
		if b, err = json.MarshalIndent(exp, "", "  "); err != nil {
			return fail(stderr, err)
		}
	case "text":
		b = []byte(idacquireText(exp))
	}
	if err := emit(*out, b, stdout); err != nil {
		return fail(stderr, err)
	}
	return exitOK
}

func idacquireText(exp idgraph.Export) string {
	entries, criticals := 0, 0
	for _, p := range exp.Principals {
		if p.Entry {
			entries++
		}
	}
	for _, a := range exp.Assets {
		if a.Critical {
			criticals++
		}
	}
	return fmt.Sprintf("Identity export: %d principal(s), %d asset(s), %d relation(s); %d entry principal(s), %d critical asset(s)\n"+
		"Ready for \"ghostd idgraph\" or \"ghostd attackpath\" (offline, read-only).\n",
		len(exp.Principals), len(exp.Assets), len(exp.Edges), entries, criticals)
}
