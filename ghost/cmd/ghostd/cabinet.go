// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"github.com/SamGhosted/SENTINEL/ghost/internal/pqsig"
	"io"
	"os"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/app"
	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/cabinet"
	"github.com/SamGhosted/SENTINEL/ghost/internal/confaudit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
	"github.com/SamGhosted/SENTINEL/ghost/internal/orgaudit"
)

// cmdCabinet builds the firm-grade report (docs/ghost/RAPPORT-CABINET.md).
//
//	ghostd cabinet build -mission M.json -sets A.json,B.json [-previous P.json,..]
//	    [-config EXPORT.json,..] [-org ANSWERS.json] -out RAPPORT.md|.html [-key KEY]
//	ghostd cabinet verify -in RAPPORT -seal RAPPORT.seal.json -pub KEY.pem
func cmdCabinet(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 && args[0] == "verify" {
		return cabinetVerify(args[1:], stdout, stderr)
	}
	if len(args) == 0 || args[0] != "build" {
		fmt.Fprintln(stderr, "usage: ghostd cabinet build -mission M.json -sets A.json[,..] -out RAPPORT.md|RAPPORT.html [-previous ..] [-config ..] [-org ..] [-key KEY] | verify -in RAPPORT -seal SEAL -pub PEM")
		return exitUsage
	}
	fs := newFlags("cabinet build", stderr)
	mission := fs.String("mission", "", "mission `file` (ghost.cabinet.mission.v1)")
	sets := fs.String("sets", "", "findings sets, comma-separated")
	previous := fs.String("previous", "", "findings sets of the previous assessment (re-audit), comma-separated")
	config := fs.String("config", "", "collector exports, for the configuration scores")
	org := fs.String("org", "", "organisational answers files, for the maturity scores")
	out := fs.String("out", "", "report `file`: .md (Markdown) or .html (printable to PDF)")
	key := fs.String("key", "", "seal with the Ed25519 key at this `file` (created if missing); writes OUT.seal.json and OUT.pub.pem")
	if fs.Parse(args[1:]) != nil || *mission == "" || *sets == "" || *out == "" {
		fs.Usage()
		return exitUsage
	}
	raw, err := os.ReadFile(*mission)
	if err != nil {
		return fail(stderr, err)
	}
	m, err := cabinet.ParseMission(raw)
	if err != nil {
		return fail(stderr, err)
	}
	in := cabinet.Input{Mission: m, Now: time.Now()}
	if in.Sets, err = readSets(*sets); err != nil {
		return fail(stderr, err)
	}
	if *previous != "" {
		if in.Previous, err = readSets(*previous); err != nil {
			return fail(stderr, err)
		}
	}
	for _, f := range splitList(*config) {
		b, err := os.ReadFile(f) // #nosec G304 -- file named by the operator on the command line or in the configuration
		if err != nil {
			return fail(stderr, err)
		}
		r, err := confaudit.Audit(b)
		if err != nil {
			return fail(stderr, err)
		}
		in.Config = append(in.Config, r)
	}
	for _, f := range splitList(*org) {
		b, err := os.ReadFile(f) // #nosec G304 -- file named by the operator on the command line or in the configuration
		if err != nil {
			return fail(stderr, err)
		}
		r, err := orgaudit.Evaluate(b)
		if err != nil {
			return fail(stderr, err)
		}
		in.Org = append(in.Org, r)
	}
	d, err := cabinet.Build(in)
	if err != nil {
		return fail(stderr, err)
	}
	var doc string
	switch {
	case strings.HasSuffix(*out, ".html"):
		if doc, err = d.HTML(); err != nil {
			return fail(stderr, err)
		}
	case strings.HasSuffix(*out, ".md"):
		doc = d.Markdown()
	default:
		return fail(stderr, errors.New("-out must end in .md or .html"))
	}
	if err := os.WriteFile(*out, []byte(doc), 0o600); err != nil {
		return fail(stderr, err)
	}
	if *key != "" {
		priv, _, err := app.LoadOrCreateKey(*key)
		if err != nil {
			return fail(stderr, err)
		}
		// Post-quantum seal: hybrid key derived from the stored key.
		hk, err := pqsig.FromEd25519(priv, "ghost.cabinet.mldsa65.v1")
		if err != nil {
			return fail(stderr, err)
		}
		s, err := cabinet.SealHybrid([]byte(doc), hk, time.Now())
		if err != nil {
			return fail(stderr, err)
		}
		sb, _ := json.MarshalIndent(s, "", "  ")
		pem := audit.MarshalHybridPublicKeyPEM(hk.Public())
		if err := os.WriteFile(*out+".pub.pem", pem, 0o644); err != nil { // #nosec G306 -- a public key is meant to be shared
			return fail(stderr, err)
		}
		if err := os.WriteFile(*out+".seal.json", append(sb, '\n'), 0o644); err != nil { // #nosec G306 -- a seal is public
			return fail(stderr, err)
		}
	}
	fmt.Fprintf(stdout, "rapport : %s — %d constat(s), risque global %s\n", *out, len(d.Items), d.Overall)
	return exitOK
}

func readSets(list string) ([]finding.Set, error) {
	var out []finding.Set
	for _, f := range splitList(list) {
		b, err := os.ReadFile(f) // #nosec G304 -- file named by the operator on the command line or in the configuration
		if err != nil {
			return nil, err
		}
		s, err := finding.ParseSet(b)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
		out = append(out, s)
	}
	return out, nil
}

func cabinetVerify(args []string, stdout, stderr io.Writer) int {
	fs := newFlags("cabinet verify", stderr)
	in := fs.String("in", "", "report `file`")
	seal := fs.String("seal", "", "seal `file`")
	pub := fs.String("pub", "", "trusted public key `file` (PEM), obtained independently of the report")
	if fs.Parse(args) != nil || *in == "" || *seal == "" || *pub == "" {
		fs.Usage()
		return exitUsage
	}
	doc, err := os.ReadFile(*in)
	if err != nil {
		return fail(stderr, err)
	}
	sj, err := os.ReadFile(*seal)
	if err != nil {
		return fail(stderr, err)
	}
	pb, err := os.ReadFile(*pub)
	if err != nil {
		return fail(stderr, err)
	}
	keys, err := audit.ParsePublicKeysPEM(pb)
	if err != nil || len(keys) == 0 {
		return fail(stderr, errors.New("no public key in -pub"))
	}
	for _, k := range keys {
		if s, err := cabinet.Verify(doc, sj, k); err == nil {
			fmt.Fprintf(stdout, "intact : scellé le %s par la clé %s\n", s.SignedAt, s.KeyID)
			return exitOK
		}
	}
	_, err = cabinet.Verify(doc, sj, keys[0])
	return fail(stderr, err)
}
