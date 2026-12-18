// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Command ghostd assembles the whole GHOST core on the real file-backed audit
// ledger (decision point, approval service, orchestrator, egress controller,
// one set of shared stores) and runs a short demo: a few requests go through
// the full path, each step is journaled before the next, the ledger is closed
// and then verified.
//
// Development key (decisions D11, D12): the ledger signing key is read from
// -key (or $GHOST_SIGNING_KEY_FILE, a path, never the key itself) and created
// there on first run, mode 0600. It must stay out of Git: the default lives
// under -data (.ghost-dev/, ignored) and a key path Git could track is
// refused. -ephemeral-key uses an in-memory key instead.
//
// -anchors appends the final signed checkpoint to a file kept outside GHOST
// (§6.2), in the format ghost-verify -anchor reads.
//
// Usage (demo, without a subcommand):
//
//	ghostd [-data DIR] [-key FILE | -ephemeral-key] [-anchors FILE]
//
// Afterwards, verify independently with:
//
//	ghost-verify -key DIR/ledger-pub.pem [-anchor FILE] DIR/ledger
//
// Operator control (docs/ghost/GHOSTD.md): "ghostd serve" runs the core with
// the passive, cbom and discovery engines behind a Unix socket; the other subcommands
// (mandate, engines, submit, approval, kill, checkpoint, verify) talk to it.
// "ghostd help" lists them.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/app"
	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/isolation"
	"github.com/SamGhosted/SENTINEL/ghost/internal/modules/red"
)

func main() {
	// An engine child is this same program re-executed by the engine runner
	// (docs/ghost/ISOLATION.md): it must be recognised before anything else.
	isolation.MaybeRunChild(red.ChildRegistry())
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := runCtx(ctx, args(), os.Stdin, os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

func args() []string { return os.Args[1:] }

// run is the entry point without input or cancellation (tests, demo).
func run(args []string, stdout, stderr io.Writer) int {
	return runCtx(context.Background(), args, strings.NewReader(""), stdout, stderr)
}

// runDemo is the former behaviour of ghostd: a few requests through the full
// path on a demo data set, then the ledger is verified.
func runDemo(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("ghostd", flag.ContinueOnError)
	fs.SetOutput(stderr)
	data := fs.String("data", envOr("GHOST_DATA_DIR", ".ghost-dev"), "directory for the ledger and the public key")
	key := fs.String("key", os.Getenv("GHOST_SIGNING_KEY_FILE"), "signing key `file` (created if missing); default DATA/dev-signing.key")
	ephemeral := fs.Bool("ephemeral-key", false, "use an in-memory key, nothing written")
	anchors := fs.String("anchors", "", "append the final signed checkpoint to this `file` (JSON Lines, for ghost-verify -anchor)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 || (*ephemeral && *key != "") {
		fs.Usage()
		return 2
	}
	// The former variable name invited putting the key itself in the
	// environment; refuse it rather than guess, and never echo its value.
	if _, set := os.LookupEnv("GHOST_SIGNING_KEY"); set {
		fmt.Fprintln(stderr, "error: GHOST_SIGNING_KEY is no longer read; set GHOST_SIGNING_KEY_FILE to the key file path (never the key itself)")
		return 2
	}
	keyPath := *key
	switch {
	case *ephemeral:
		keyPath = ""
	case keyPath == "":
		keyPath = filepath.Join(*data, "dev-signing.key")
	}

	ctx := context.Background()
	a, err := app.New(app.Config{DataDir: *data, KeyPath: keyPath, Engines: []app.EngineFactory{app.DemoEngine}})
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	if a.UnsignedApprovals {
		fmt.Fprintln(stderr, "warning: approvals are not strongly authenticated (development)")
	}
	for _, req := range app.DemoRequests(time.Now().UTC()) {
		out, err := a.Submit(ctx, req)
		if err != nil {
			fmt.Fprintf(stderr, "error: %s: %v\n", req.ID, err)
			_ = a.Close(ctx)
			return 1
		}
		fmt.Fprintf(stdout, "%-20s %-10s %v\n", req.ID, out.Status, out.Decision.Reasons)
	}
	cp, err := a.Checkpoint(ctx)
	if err == nil && *anchors != "" {
		err = appendAnchor(*anchors, cp)
	}
	if err = errors.Join(err, a.Close(ctx)); err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}

	pemData, err := os.ReadFile(a.PubPath)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	pubs, err := audit.ParseLedgerKeysPEM(pemData)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	rep, err := audit.Verify(a.Dir, pubs)
	if err != nil {
		fmt.Fprintln(stderr, "ledger INVALID:", err)
		return 1
	}
	anchorArg := ""
	if *anchors != "" {
		anchorArg = "-anchor " + *anchors + " "
	}
	fmt.Fprintf(stdout, "ledger valid: %d entries, %d checkpoint(s)\nverify: ghost-verify -key %s %s%s\n",
		rep.Entries, rep.Checkpoints, a.PubPath, anchorArg, a.Dir)
	return 0
}

// appendAnchor appends cp, one JSON object per line, durably.
func appendAnchor(path string, cp audit.Checkpoint) error {
	line, err := json.Marshal(cp)
	if err != nil {
		return err
	}
	return appendLine(path, line)
}

// appendLine appends line and a newline to path, durably.
func appendLine(path string, line []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600) // #nosec G304 -- operator's path
	if err != nil {
		return err
	}
	if _, err := f.Write(append(append([]byte(nil), line...), '\n')); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

func envOr(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}
