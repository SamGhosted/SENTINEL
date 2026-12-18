// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Command ghost-toolimport imports the report of a third-party tool (Trivy,
// OWASP ZAP, Nuclei) run under a signed mandate, keeps only what lies in the
// mandate's scope and writes a GHOST findings set (docs/ghost/INTEGRATIONS-OUTILS.md).
//
// The import is journaled BEFORE the report is read (fail closed: a journal
// that cannot be written stops the import) and closed with the counts and
// the report's SHA-256.
//
//	ghost-toolimport -tool trivy|zap|nuclei -in REPORT -mandate REF -operator NAME
//	    (-hosts h1,*.h2 | -artifacts a1,a2*) [-observed-at RFC3339] [-out SET.json]
//	    [-data DIR] [-key FILE]
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/app"
	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
	"github.com/SamGhosted/SENTINEL/ghost/internal/toolimport"
)

const ledgerDir = "toolimport-ledger"

func main() { os.Exit(run(context.Background(), os.Args[1:], os.Stdout, os.Stderr)) }

func list(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("ghost-toolimport", flag.ContinueOnError)
	fs.SetOutput(stderr)
	tool := fs.String("tool", "", "trivy, zap or nuclei")
	in := fs.String("in", "", "tool report `file` (Trivy JSON, ZAP traditional JSON, Nuclei JSONL)")
	mandate := fs.String("mandate", "", "reference of the signed mandate the tool was run under (required)")
	operator := fs.String("operator", "", "auditor who ran the tool (required)")
	hosts := fs.String("hosts", "", "hosts in the mandate's scope, comma-separated (*.domain for sub-domains)")
	artifacts := fs.String("artifacts", "", "artifacts in scope (Trivy), comma-separated (suffix * for a prefix)")
	observed := fs.String("observed-at", "", "scan time, RFC 3339 UTC (default: now)")
	out := fs.String("out", "", "findings set `file` (default standard output)")
	remedies := fs.String("remedies", "", "also write the tools' remediation texts (rule -> text) to this `file`")
	data := fs.String("data", ".ghost-dev", "directory of the import journal")
	key := fs.String("key", "", "journal signing key `file` (default DATA/dev-signing.key, created if missing)")
	if fs.Parse(args) != nil || *tool == "" || *in == "" {
		fs.Usage()
		return 2
	}
	if *mandate == "" || *operator == "" {
		fmt.Fprintln(stderr, "refused: an import needs the mandate reference and the operator (-mandate, -operator)")
		return 2
	}
	scope := toolimport.Scope{Hosts: list(*hosts), Artifacts: list(*artifacts)}
	if len(scope.Hosts)+len(scope.Artifacts) == 0 {
		fmt.Fprintln(stderr, "refused: no scope (-hosts or -artifacts, copied from the mandate)")
		return 2
	}
	at := *observed
	if at == "" {
		at = time.Now().UTC().Format(time.RFC3339)
	}
	if t, err := time.Parse(time.RFC3339, at); err != nil {
		fmt.Fprintln(stderr, "-observed-at must be RFC 3339")
		return 2
	} else {
		at = t.UTC().Format(time.RFC3339)
	}
	if err := doImport(ctx, *tool, *in, *mandate, *operator, at, scope, *data, *key, *out, *remedies, stdout, stderr); err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	return 0
}

func openLedger(data, keyPath string) (*audit.FileLedger, error) {
	if keyPath == "" {
		keyPath = filepath.Join(data, "dev-signing.key")
	}
	if err := os.MkdirAll(data, 0o700); err != nil {
		return nil, err
	}
	priv, _, err := app.LoadOrCreateKey(keyPath)
	if err != nil {
		return nil, err
	}
	signer, err := audit.NewEd25519Signer(priv)
	if err != nil {
		return nil, err
	}
	return audit.OpenFileLedger(filepath.Join(data, ledgerDir), audit.Options{Signer: signer})
}

func doImport(ctx context.Context, tool, in, mandate, operator, at string, scope toolimport.Scope, data, key, out, remedies string, stdout, stderr io.Writer) (err error) {
	led, err := openLedger(data, key)
	if err != nil {
		return fmt.Errorf("journal unavailable, nothing imported: %w", err)
	}
	defer func() {
		if _, cerr := led.Checkpoint(ctx); err == nil && cerr != nil {
			err = cerr
		}
		if cerr := led.Close(); err == nil && cerr != nil {
			err = cerr
		}
	}()
	scopeSum := sha256.Sum256([]byte(strings.Join(scope.Hosts, ",") + "\x00" + strings.Join(scope.Artifacts, ",")))
	reqID := "toolimport-" + time.Now().UTC().Format("20060102T150405.000000000Z")
	if _, err := led.Append(ctx, audit.Event{Time: time.Now().UTC(), Actor: operator, Kind: "toolimport.start", MandateID: mandate, RequestID: reqID,
		Data: map[string]string{"tool": tool, "file": filepath.Base(in), "scope_sha256": hex.EncodeToString(scopeSum[:])}}); err != nil {
		return fmt.Errorf("journal refused the start entry, nothing imported: %w", err)
	}
	raw, err := os.ReadFile(in) // #nosec G304 -- file named by the operator on the command line or in the configuration
	if err != nil {
		return err
	}
	res, err := toolimport.Import(tool, raw, toolimport.Options{Scope: scope, ObservedAt: at})
	status := "done"
	if err != nil {
		status = "failed"
	}
	if _, jerr := led.Append(ctx, audit.Event{Time: time.Now().UTC(), Actor: operator, Kind: "toolimport." + status, MandateID: mandate, RequestID: reqID,
		Data: map[string]string{"tool": tool, "report_sha256": res.ReportSHA, "findings": fmt.Sprint(len(res.Findings)),
			"out_of_scope": fmt.Sprint(res.OutOfScope), "skipped": fmt.Sprint(res.Skipped)}}); jerr != nil {
		return errors.Join(err, fmt.Errorf("journal refused the closing entry: %w", jerr))
	}
	if err != nil {
		return err
	}
	targets := res.Targets
	if len(targets) == 0 {
		targets = append(append([]string{}, scope.Hosts...), scope.Artifacts...)
		sort.Strings(targets)
	}
	basis := sha256.Sum256([]byte(tool + "\x00" + res.ReportSHA))
	set, err := finding.NewSet(finding.Source{Engine: tool, Technique: toolimport.Techniques[tool], Targets: targets, Basis: hex.EncodeToString(basis[:])},
		finding.Batch{Findings: res.Findings, Complete: true})
	if err != nil {
		return err
	}
	b, err := set.Marshal()
	if err != nil {
		return err
	}
	if out == "" {
		_, err = stdout.Write(append(b, '\n'))
	} else {
		err = os.WriteFile(out, append(b, '\n'), 0o600)
	}
	if err != nil {
		return err
	}
	if remedies != "" {
		rb, _ := json.MarshalIndent(res.Remedies, "", "  ")
		if err := os.WriteFile(remedies, append(rb, '\n'), 0o600); err != nil {
			return err
		}
	}
	fmt.Fprintf(stderr, "%s: %d constat(s), %d hors périmètre rejeté(s), %d ignoré(s) (faux positif ou contrôle réussi) — rapport sha256 %s\n",
		tool, len(res.Findings), res.OutOfScope, res.Skipped, res.ReportSHA)
	return nil
}
