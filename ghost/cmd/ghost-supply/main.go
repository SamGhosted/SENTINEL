// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Command ghost-supply checks software integrity (B31): the deployed
// artifacts against their signed provenance, the builder identity, and the
// dependencies that are no longer maintained.
//
//	ghost-supply -provenance P1.json,P2.json -keys keys.json -deployed DIR
//	             [-policy policy.json] [-deps deps.json] [-format text|json]
//
// keys.json maps a key ID to an Ed25519 public key (base64). Exit status:
// 0 nothing found, 3 findings, 1 error, 2 usage.
package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"github.com/SamGhosted/SENTINEL/ghost/internal/pqsig"
	"io"
	"os"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/supply"
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func readJSON(path string, v any) error {
	raw, err := os.ReadFile(path) // #nosec G304 -- file named by the operator
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, v)
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("ghost-supply", flag.ContinueOnError)
	fs.SetOutput(stderr)
	prov := fs.String("provenance", "", "signed provenance files (DSSE), comma-separated")
	keysPath := fs.String("keys", "", "trusted keys (key ID -> Ed25519 public key, base64)")
	deployed := fs.String("deployed", "", "directory of the deployed artifacts")
	policyPath := fs.String("policy", "", "policy (builders, only_approved_names)")
	depsPath := fs.String("deps", "", "dependencies with their last release (JSON list)")
	years := fs.Int("years", 2, "a dependency without release for this many years is stale")
	format := fs.String("format", "text", "text or json")
	if fs.Parse(args) != nil {
		return 2
	}
	fail := func(err error) int { fmt.Fprintln(stderr, "erreur :", err); return 1 }
	if *prov == "" || *keysPath == "" || *deployed == "" {
		return fail(errors.New("-provenance, -keys et -deployed requis"))
	}
	var raw map[string]string
	if err := readJSON(*keysPath, &raw); err != nil {
		return fail(err)
	}
	keys := map[string]ed25519.PublicKey{}
	for id, b := range raw {
		k, err := base64.StdEncoding.DecodeString(b)
		if err != nil || !pqsig.ValidPublicKey(k) {
			return fail(fmt.Errorf("clé %q invalide", id))
		}
		keys[id] = k
	}
	var approved []supply.Artifact
	for _, p := range strings.Split(*prov, ",") {
		b, err := os.ReadFile(strings.TrimSpace(p)) // #nosec G304 -- file named by the operator
		if err != nil {
			return fail(err)
		}
		as, err := supply.ReadProvenance(b, keys)
		if err != nil {
			return fail(fmt.Errorf("%s : %w", p, err))
		}
		approved = append(approved, as...)
	}
	var pol supply.Policy
	if *policyPath != "" {
		if err := readJSON(*policyPath, &pol); err != nil {
			return fail(err)
		}
	}
	dep, err := supply.HashFiles(*deployed)
	if err != nil {
		return fail(err)
	}
	findings := supply.Check(approved, dep, pol)
	if *depsPath != "" {
		var deps []supply.Dependency
		if err := readJSON(*depsPath, &deps); err != nil {
			return fail(err)
		}
		findings = append(findings, supply.Abandoned(deps, time.Now(), *years)...)
	}
	if *format == "json" {
		b, _ := json.MarshalIndent(map[string]any{"approved": approved, "deployed": len(dep), "findings": findings}, "", "  ")
		_, _ = stdout.Write(append(b, '\n'))
	} else {
		fmt.Fprintf(stdout, "%d artefact(s) approuvé(s), %d déployé(s), %d constat(s)\n", len(approved), len(dep), len(findings))
		for _, f := range findings {
			fmt.Fprintf(stdout, "[%s] %s : %s — %s\n         → %s\n", f.Severity, f.Name, f.Title, f.Detail, f.Fix)
		}
	}
	if len(findings) > 0 {
		return 3
	}
	return 0
}
