// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Command ghost-trustgraph checks a trust graph snapshot (B39): every
// deployment's chain from what runs back to its source, SBOM, identity,
// certificate, owner and data. With -previous it reports only the breaks
// that appeared and those that were repaired since that snapshot.
//
// Usage:
//
//	ghost-trustgraph [-policy policy.json] [-previous prev.json] [-json] snapshot.json
//	ghost-trustgraph feed -provenance P1,P2 -keys keys.json [-book certbook.json]
//	                 [-running running.json] [-extra client.json] -out snapshot.json
//
// feed builds a snapshot from GHOST's own records: signed provenance (B31),
// the certificate book (B29) and what runs (running.json: a list of
// {"ID","Name","Digest","Identity","Cert","Owner"}), merged with the
// client's export (-extra).
//
// Exit codes: 0 no (new) break, 1 breaks found, 2 usage or input error.
package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"github.com/SamGhosted/SENTINEL/ghost/internal/pqsig"
	"io"
	"os"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/supply"
	"github.com/SamGhosted/SENTINEL/ghost/internal/trust"
	"github.com/SamGhosted/SENTINEL/ghost/internal/trustgraph"
)

const maxInput = 64 << 20

func read(path string) ([]byte, error) {
	f, err := os.Open(path) // #nosec G304 -- the path is the user's argument
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, maxInput+1))
	if err == nil && len(b) > maxInput {
		err = fmt.Errorf("%s: too large", path)
	}
	return b, err
}

func load(path string) (*trustgraph.Graph, error) {
	b, err := read(path)
	if err != nil {
		return nil, err
	}
	return trustgraph.Parse(b)
}

func main() { os.Exit(run(os.Args[1:], time.Now(), os.Stdout, os.Stderr)) }

func run(args []string, now time.Time, stdout, stderr io.Writer) int {
	if len(args) > 0 && args[0] == "feed" {
		return feed(args[1:], stdout, stderr)
	}
	fs := flag.NewFlagSet("ghost-trustgraph", flag.ContinueOnError)
	fs.SetOutput(stderr)
	polPath := fs.String("policy", "", "policy file (approved workflows, SBOM required, certificate warning)")
	prevPath := fs.String("previous", "", "previous snapshot: report only what changed since")
	asJSON := fs.Bool("json", false, "JSON output")
	if err := fs.Parse(args); err != nil || fs.NArg() != 1 {
		fmt.Fprintln(stderr, "usage: ghost-trustgraph [-policy policy.json] [-previous prev.json] [-json] snapshot.json")
		return 2
	}
	var pol trustgraph.Policy
	if *polPath != "" {
		b, err := read(*polPath)
		if err == nil {
			err = json.Unmarshal(b, &pol)
		}
		if err != nil {
			fmt.Fprintln(stderr, "error: policy:", err)
			return 2
		}
	}
	g, err := load(fs.Arg(0))
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 2
	}
	cur := g.Check(pol, now)
	appeared, repaired := cur, []trustgraph.Break(nil)
	if *prevPath != "" {
		pg, err := load(*prevPath)
		if err != nil {
			fmt.Fprintln(stderr, "error: previous:", err)
			return 2
		}
		appeared, repaired = trustgraph.Diff(pg.Check(pol, now), cur)
	}
	if *asJSON {
		_ = json.NewEncoder(stdout).Encode(map[string]any{"breaks": cur, "appeared": appeared, "repaired": repaired})
	} else {
		fmt.Fprintf(stdout, "Chaînes de confiance : %d rupture(s), %d nouvelle(s), %d réparée(s)\n", len(cur), len(appeared), len(repaired))
		for _, b := range appeared {
			fmt.Fprintf(stdout, "NOUVELLE [%s] %s : %s sur %s (%s)\n", b.Severity, b.Deployment, b.Code, b.Node, b.Detail)
		}
		for _, b := range repaired {
			fmt.Fprintf(stdout, "réparée %s : %s sur %s\n", b.Deployment, b.Code, b.Node)
		}
	}
	if len(appeared) > 0 {
		return 1
	}
	return 0
}

func feed(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("ghost-trustgraph feed", flag.ContinueOnError)
	fs.SetOutput(stderr)
	prov := fs.String("provenance", "", "signed provenance files (DSSE), comma-separated")
	keysPath := fs.String("keys", "", "trusted keys (key ID -> Ed25519 public key, base64)")
	bookPath := fs.String("book", "", "certificate book (ghost-trust inventory -state)")
	runPath := fs.String("running", "", "what runs (JSON list)")
	extra := fs.String("extra", "", "client's snapshot to merge")
	out := fs.String("out", "", "snapshot to write")
	if fs.Parse(args) != nil || *out == "" {
		fmt.Fprintln(stderr, "usage: ghost-trustgraph feed -provenance P -keys K [-book B] [-running R] [-extra S] -out snapshot.json")
		return 2
	}
	fail := func(err error) int { fmt.Fprintln(stderr, "error:", err); return 2 }
	var src trustgraph.Sources
	if *prov != "" {
		b, err := read(*keysPath)
		if err != nil {
			return fail(err)
		}
		var raw map[string]string
		if err := json.Unmarshal(b, &raw); err != nil {
			return fail(err)
		}
		keys := map[string]ed25519.PublicKey{}
		for id, v := range raw {
			k, err := base64.StdEncoding.DecodeString(v)
			if err != nil || !pqsig.ValidPublicKey(k) {
				return fail(fmt.Errorf("key %q invalid", id))
			}
			keys[id] = k
		}
		for _, p := range strings.Split(*prov, ",") {
			b, err := read(strings.TrimSpace(p))
			if err != nil {
				return fail(err)
			}
			as, err := supply.ReadProvenance(b, keys)
			if err != nil {
				return fail(fmt.Errorf("%s: %w", p, err))
			}
			src.Approved = append(src.Approved, as...)
		}
	}
	if *bookPath != "" {
		bk, err := trust.OpenBook(*bookPath)
		if err != nil {
			return fail(err)
		}
		src.Certs = bk
	}
	if *runPath != "" {
		b, err := read(*runPath)
		if err == nil {
			err = json.Unmarshal(b, &src.Deployments)
		}
		if err != nil {
			return fail(err)
		}
	}
	if *extra != "" {
		b, err := read(*extra)
		if err != nil {
			return fail(err)
		}
		var s struct {
			Nodes []trustgraph.Node `json:"nodes"`
			Edges []trustgraph.Edge `json:"edges"`
		}
		if err := json.Unmarshal(b, &s); err != nil {
			return fail(err)
		}
		src.Nodes, src.Edges = s.Nodes, s.Edges
	}
	nodes, edges := trustgraph.Feed(src)
	if _, err := trustgraph.New(nodes, edges); err != nil {
		return fail(err)
	}
	b, _ := json.MarshalIndent(map[string]any{"nodes": nodes, "edges": edges}, "", "  ")
	if err := os.WriteFile(*out, append(b, '\n'), 0o600); err != nil {
		return fail(err)
	}
	fmt.Fprintf(stdout, "%d nœud(s), %d lien(s) écrits dans %s\n", len(nodes), len(edges), *out)
	return 0
}
