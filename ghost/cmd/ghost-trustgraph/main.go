// Command ghost-trustgraph checks a trust graph snapshot (B39): every
// deployment's chain from what runs back to its source, SBOM, identity,
// certificate, owner and data. With -previous it reports only the breaks
// that appeared and those that were repaired since that snapshot.
//
// Usage:
//
//	ghost-trustgraph [-policy policy.json] [-previous prev.json] [-json] snapshot.json
//
// Exit codes: 0 no (new) break, 1 breaks found, 2 usage or input error.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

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
