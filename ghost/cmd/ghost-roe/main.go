// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Command ghost-roe applies the audit convention of a controlled test
// (docs/ghost/TESTS-CONTROLES.md).
//
//	ghost-roe check -convention CONV.json
//	ghost-roe gate  -convention CONV.json -step STEP.json -operator NAME [-stop-file PATH] [-data DIR]
//	ghost-roe stop  -stop-file PATH -operator NAME -reason TEXT [-data DIR]
//	ghost-roe proof -in PROOF.json
//
// "gate" journals its decision BEFORE answering; if the journal cannot be
// written, the answer is a refusal (fail closed). An emergency stop is a
// file: while it exists, every gate refuses. A stop is journaled when
// possible, but takes effect even if the journal fails.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/app"
	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/roe"
)

const ledgerDir = "roe-ledger"

func main() { os.Exit(run(context.Background(), os.Args[1:], time.Now, os.Stdout, os.Stderr)) }

func run(ctx context.Context, args []string, now func() time.Time, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: ghost-roe check|gate|stop|proof ...")
		return 2
	}
	fs := flag.NewFlagSet("ghost-roe "+args[0], flag.ContinueOnError)
	fs.SetOutput(stderr)
	convPath := fs.String("convention", "", "convention `file` (ghost.convention.v1)")
	stepPath := fs.String("step", "", "step `file`: target, level, kind, approvals")
	in := fs.String("in", "", "proof record `file`")
	operator := fs.String("operator", "", "auditor asking")
	stopFile := fs.String("stop-file", "", "emergency stop file: while it exists, every step is refused")
	reason := fs.String("reason", "", "reason of the stop")
	data := fs.String("data", ".ghost-dev", "journal directory")
	key := fs.String("key", "", "journal signing key `file` (default DATA/dev-signing.key)")
	if fs.Parse(args[1:]) != nil {
		return 2
	}
	switch args[0] {
	case "check":
		c, err := readConv(*convPath)
		if err != nil {
			fmt.Fprintln(stderr, "error:", err)
			return 1
		}
		if p := c.Problems(); len(p) > 0 {
			fmt.Fprintln(stdout, "convention NON UTILISABLE :")
			for _, x := range p {
				fmt.Fprintln(stdout, " -", x)
			}
			return 1
		}
		fmt.Fprintf(stdout, "convention %s valide : %d cible(s), %d exclusion(s), niveau max L%d, %d créneau(x)\n", c.Reference, len(c.Scope), len(c.Exclusions), c.MaxLevel, len(c.Windows))
		return 0
	case "proof":
		raw, err := os.ReadFile(*in) // #nosec G703 -- file named by the operator on the command line or in the configuration
		if err != nil {
			fmt.Fprintln(stderr, "error:", err)
			return 1
		}
		var p roe.Proof
		if err := json.Unmarshal(raw, &p); err != nil {
			fmt.Fprintln(stderr, "error: not a proof record:", err)
			return 1
		}
		if pr := p.Problems(); len(pr) > 0 {
			fmt.Fprintln(stdout, "preuve REFUSÉE :\n - "+strings.Join(pr, "\n - "))
			return 1
		}
		fmt.Fprintln(stdout, "preuve conforme aux règles")
		return 0
	case "stop":
		if *stopFile == "" || *operator == "" || *reason == "" {
			fmt.Fprintln(stderr, "stop needs -stop-file, -operator and -reason")
			return 2
		}
		// The stop takes effect first; journaling it must not delay it.
		if err := os.WriteFile(*stopFile, []byte(now().UTC().Format(time.RFC3339)+" "+*operator+": "+*reason+"\n"), 0o600); err != nil { // #nosec G703 -- file named by the operator on the command line or in the configuration
			fmt.Fprintln(stderr, "error: stop file not written:", err)
			return 1
		}
		if err := journal(ctx, *data, *key, *operator, "roe.stop", "", map[string]string{"reason": *reason}, now); err != nil {
			fmt.Fprintln(stderr, "warning: stop in force but not journaled:", err)
		}
		fmt.Fprintln(stdout, "ARRÊT D'URGENCE en vigueur : toutes les étapes sont refusées tant que", *stopFile, "existe")
		return 0
	case "gate":
		if *operator == "" {
			fmt.Fprintln(stderr, "gate needs -operator")
			return 2
		}
		c, err := readConv(*convPath)
		if err != nil {
			fmt.Fprintln(stderr, "REFUSÉ:", err)
			return 1
		}
		raw, err := os.ReadFile(*stepPath) // #nosec G703 -- file named by the operator on the command line or in the configuration
		if err != nil {
			fmt.Fprintln(stderr, "REFUSÉ:", err)
			return 1
		}
		var s roe.Step
		if err := json.Unmarshal(raw, &s); err != nil {
			fmt.Fprintln(stderr, "REFUSÉ: not a step:", err)
			return 1
		}
		stopped := false
		if *stopFile != "" {
			if _, err := os.Stat(*stopFile); err == nil || !errors.Is(err, os.ErrNotExist) { // #nosec G703 -- file named by the operator on the command line or in the configuration
				stopped = true // present, or unknown: treated as stopped
			}
		}
		t := now()
		d := roe.Gate(c, s, t, stopped)
		kind := "roe.refused"
		if d.Allowed {
			kind = "roe.allowed"
		}
		if err := journal(ctx, *data, *key, *operator, kind, c.Mandate, map[string]string{
			"convention": c.Reference, "target": s.Target, "level": fmt.Sprint(s.Level), "kind": s.Kind,
			"reasons": strings.Join(d.Reasons, "; "),
		}, now); err != nil {
			fmt.Fprintln(stdout, "REFUSÉ : journal indisponible, aucune étape ne démarre sans trace :", err)
			return 1
		}
		if !d.Allowed {
			fmt.Fprintln(stdout, "REFUSÉ :\n - "+strings.Join(d.Reasons, "\n - "))
			return 1
		}
		fmt.Fprintf(stdout, "AUTORISÉ : %s sur %s (L%d), décision journalisée. Règles de preuve :\n - %s\n", s.Kind, s.Target, s.Level, strings.Join(roe.ProofRules, "\n - "))
		return 0
	}
	fmt.Fprintln(stderr, "usage: ghost-roe check|gate|stop|proof ...")
	return 2
}

func readConv(path string) (roe.Convention, error) {
	raw, err := os.ReadFile(path) // #nosec G304 G703 -- file named by the operator on the command line or in the configuration
	if err != nil {
		return roe.Convention{}, err
	}
	return roe.Parse(raw)
}

func journal(ctx context.Context, data, keyPath, actor, kind, mandate string, d map[string]string, now func() time.Time) (err error) {
	if keyPath == "" {
		keyPath = filepath.Join(data, "dev-signing.key")
	}
	if err := os.MkdirAll(data, 0o700); err != nil { // #nosec G703 -- file named by the operator on the command line or in the configuration
		return err
	}
	priv, _, err := app.LoadOrCreateKey(keyPath)
	if err != nil {
		return err
	}
	signer, err := audit.NewEd25519Signer(priv)
	if err != nil {
		return err
	}
	led, err := audit.OpenFileLedger(filepath.Join(data, ledgerDir), audit.Options{Signer: signer})
	if err != nil {
		return err
	}
	defer func() {
		if cerr := led.Close(); err == nil {
			err = cerr
		}
	}()
	t := now().UTC()
	if _, err = led.Append(ctx, audit.Event{Time: t, Actor: actor, Kind: kind, MandateID: mandate,
		RequestID: "roe-" + t.Format("20060102T150405.000000000Z"), Data: d}); err != nil {
		return err
	}
	_, err = led.Checkpoint(ctx)
	return err
}
