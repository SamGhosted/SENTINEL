// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/codeaudit"
)

// cmdCodeaudit is the source code audit (evolution E24,
// docs/ghost/AUDIT-CODE.md). The code is read, never built or run. The
// audit and each review decision are journaled before they happen (fail
// closed), in the ledger of local audits.
//
//	ghostd codeaudit -dir SRC | -archive SRC.zip -operator NAME [-target NAME] [-history] [-osv DIR] [-sarif F,..] [-reviews F] [-format text|json|findings|cyclonedx] [-out F]
//	ghostd codeaudit review -reviews F -id ID -status confirmed|false-positive|accepted-risk|open -operator NAME [-note TEXT]
func cmdCodeaudit(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 && args[0] == "review" {
		return cmdCodeReview(ctx, args[1:], stdout, stderr)
	}
	fs := newFlags("codeaudit", stderr)
	dir := fs.String("dir", "", "source tree (a Git working tree for -history)")
	archive := fs.String("archive", "", "source archive (.zip, .tar, .tar.gz), extracted to a temporary directory")
	target := fs.String("target", "", "name of the application in the report (default: the directory name)")
	history := fs.Bool("history", false, "also look for secrets in the Git history (runs git log, read only)")
	osvDir := fs.String("osv", "", "directory of OSV archives (<Ecosystem>.zip, e.g. npm.zip, PyPI.zip, Go.zip)")
	sarif := fs.String("sarif", "", "SARIF 2.1.0 results of tools run by the client, comma-separated")
	reviews := fs.String("reviews", "", "auditor reviews file (statuses kept across runs)")
	format := fs.String("format", "text", "text (French), json, findings or cyclonedx")
	out := fs.String("out", "", "write to this `file`")
	operator := fs.String("operator", "", "auditor running the review (required)")
	data := fs.String("data", envOr("GHOST_DATA_DIR", ".ghost-dev"), "directory for the journal")
	key := fs.String("key", os.Getenv("GHOST_SIGNING_KEY_FILE"), "journal signing key `file`")
	if fs.Parse(args) != nil || (*dir == "") == (*archive == "") || *operator == "" {
		fs.Usage()
		return exitUsage
	}
	root := *dir
	name := *target
	if *archive != "" {
		tmp, err := os.MkdirTemp("", "ghost-code-")
		if err != nil {
			return fail(stderr, err)
		}
		defer os.RemoveAll(tmp)
		if err := codeaudit.Extract(*archive, tmp); err != nil {
			return fail(stderr, err)
		}
		root = tmp
		if name == "" {
			name = strings.TrimSuffix(filepath.Base(*archive), filepath.Ext(*archive))
		}
	}
	if name == "" {
		abs, _ := filepath.Abs(root)
		name = filepath.Base(abs)
	}
	led, _, err := openHostAuditLedger(*data, *key, false)
	if err != nil {
		return fail(stderr, fmt.Errorf("journal unavailable, nothing read: %w", err))
	}
	defer led.Close()
	if _, err := led.Append(ctx, audit.Event{Time: time.Now().UTC(), Actor: *operator, Kind: "codeaudit.start",
		Data: map[string]string{"target": name, "source": *dir + *archive, "history": fmt.Sprint(*history)}}); err != nil {
		return fail(stderr, fmt.Errorf("journal unavailable, nothing read: %w", err))
	}
	var o codeaudit.Options
	if *history {
		o.History = codeaudit.GitCLI{}
	}
	if *sarif != "" {
		for _, f := range strings.Split(*sarif, ",") {
			b, err := os.ReadFile(strings.TrimSpace(f)) // #nosec G304 -- operator-given file
			if err != nil {
				return fail(stderr, err)
			}
			o.SARIF = append(o.SARIF, b)
		}
	}
	if *osvDir != "" {
		cs, err := codeaudit.Dependencies(root)
		if err != nil {
			return fail(stderr, err)
		}
		if o.OSV, err = codeaudit.LoadOSV(*osvDir, cs); err != nil {
			return fail(stderr, err)
		}
	}
	r, err := codeaudit.Run(ctx, root, name, o, time.Now())
	if err != nil {
		return fail(stderr, err)
	}
	if *reviews != "" {
		rv, err := codeaudit.LoadReviews(*reviews)
		if err != nil {
			return fail(stderr, err)
		}
		r.Apply(rv)
	}
	js, _ := json.MarshalIndent(r, "", "  ")
	sum := sha256.Sum256(js)
	sha := hex.EncodeToString(sum[:])
	if _, err := led.Append(ctx, audit.Event{Time: time.Now().UTC(), Actor: *operator, Kind: "codeaudit.done",
		Data: map[string]string{"target": name, "report_sha256": sha, "issues": fmt.Sprint(len(r.Issues))}}); err != nil {
		return fail(stderr, err)
	}
	if _, err := led.Checkpoint(ctx); err != nil {
		return fail(stderr, err)
	}
	switch *format {
	case "json":
		return writeOut(*out, string(js)+"\n", stdout, stderr)
	case "cyclonedx":
		b, err := codeaudit.CycloneDX(name, r.Components, r.At)
		if err != nil {
			return fail(stderr, err)
		}
		return writeOut(*out, string(b)+"\n", stdout, stderr)
	case "findings":
		fs, err := codeaudit.Findings(r, sha)
		if err != nil {
			return fail(stderr, err)
		}
		return writeSet(*out, codeaudit.Engine, codeaudit.Technique, []string{"code:" + name}, []string{sha}, fs, stdout, stderr)
	case "text":
		return writeOut(*out, codeauditText(r), stdout, stderr)
	}
	return exitUsage
}

var sevFR = map[string]string{"critical": "CRITIQUE", "high": "ÉLEVÉ", "medium": "MOYEN", "low": "FAIBLE", "info": "INFO"}
var statusFR = map[string]string{codeaudit.StatusOpen: "à examiner", codeaudit.StatusConfirmed: "confirmé", codeaudit.StatusFalsePositive: "faux positif", codeaudit.StatusAccepted: "risque accepté"}

func codeauditText(r codeaudit.Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "GHOST — audit de code : %s, %s\n", r.Target, r.At)
	fmt.Fprintf(&b, "%d fichier(s) lu(s), %d dépendance(s), %d constat(s) : %d critique(s), %d élevé(s), %d moyen(s), %d faible(s)\n\n",
		r.Files, len(r.Components), len(r.Issues), r.Counts["critical"], r.Counts["high"], r.Counts["medium"], r.Counts["low"])
	for _, is := range r.Issues {
		loc := is.File
		if is.Line > 0 {
			loc += fmt.Sprintf(":%d", is.Line)
		}
		fmt.Fprintf(&b, "• [%s] %s (%s %s) — %s\n", sevFR[is.Severity], is.Title, is.Rule, is.CWE, statusFR[is.Status])
		fmt.Fprintf(&b, "  Où : %s\n  Extrait : %s\n", loc, is.Snippet)
		for _, s := range is.Path {
			fmt.Fprintf(&b, "  Chemin : ligne %d — %s\n", s.Line, s.What)
		}
		fmt.Fprintf(&b, "  À faire : %s\n  Identifiant : %s\n", is.Fix, is.ID)
		if is.Note != "" {
			fmt.Fprintf(&b, "  Revue (%s) : %s\n", is.Reviewer, is.Note)
		}
		b.WriteByte('\n')
	}
	b.WriteString("Limites :\n")
	for _, l := range r.Limits {
		fmt.Fprintf(&b, "- %s\n", l)
	}
	return b.String()
}

func cmdCodeReview(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := newFlags("codeaudit review", stderr)
	reviews := fs.String("reviews", "", "reviews file")
	id := fs.String("id", "", "issue identifier (from the report)")
	status := fs.String("status", "", "confirmed, false-positive, accepted-risk or open")
	note := fs.String("note", "", "justification (required for false-positive and accepted-risk)")
	operator := fs.String("operator", "", "auditor (required)")
	data := fs.String("data", envOr("GHOST_DATA_DIR", ".ghost-dev"), "directory for the journal")
	key := fs.String("key", os.Getenv("GHOST_SIGNING_KEY_FILE"), "journal signing key `file`")
	if fs.Parse(args) != nil || *reviews == "" || *id == "" || *status == "" || *operator == "" {
		fs.Usage()
		return exitUsage
	}
	led, _, err := openHostAuditLedger(*data, *key, false)
	if err != nil {
		return fail(stderr, fmt.Errorf("journal unavailable, nothing recorded: %w", err))
	}
	defer led.Close()
	journal := func(kind string, d map[string]any) error {
		m := map[string]string{}
		for k, v := range d {
			m[k] = fmt.Sprint(v)
		}
		_, err := led.Append(ctx, audit.Event{Time: time.Now().UTC(), Actor: *operator, Kind: kind, Data: m})
		return err
	}
	if err := codeaudit.SetReview(*reviews, journal, *id, *status, *operator, *note, time.Now()); err != nil {
		return fail(stderr, err)
	}
	if _, err := led.Checkpoint(ctx); err != nil {
		return fail(stderr, err)
	}
	fmt.Fprintf(stdout, "revue enregistrée : %s → %s\n", *id, statusFR[*status])
	return exitOK
}
