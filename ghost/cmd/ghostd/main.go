// Command ghostd wires the GHOST decision point to the real file-backed audit
// ledger and runs a short demo: a few requests go through Decide, each
// decision is journaled, the ledger is closed and then verified.
//
// Development key (decisions D11, D12): the ledger signing key is read from
// -key (or $GHOST_SIGNING_KEY) and created there on first run, mode 0600. It
// must stay out of Git: the default lives under -data (.ghost-dev/, ignored).
// Without a key path, an ephemeral in-memory key is used.
//
// Usage:
//
//	ghostd [-data DIR] [-key FILE]
//
// Afterwards, verify independently with:
//
//	ghost-verify -key DIR/ledger-pub.pem DIR/ledger
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/app"
	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("ghostd", flag.ContinueOnError)
	fs.SetOutput(stderr)
	data := fs.String("data", envOr("GHOST_DATA_DIR", ".ghost-dev"), "directory for the ledger and the public key")
	key := fs.String("key", os.Getenv("GHOST_SIGNING_KEY"), "signing key file (created if missing); default DATA/dev-signing.key")
	ephemeral := fs.Bool("ephemeral-key", false, "use an in-memory key, nothing written")
	if err := fs.Parse(args); err != nil {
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
	a, err := app.New(app.Config{DataDir: *data, KeyPath: keyPath})
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	for _, req := range app.DemoRequests(time.Now().UTC()) {
		d, err := a.Decide(ctx, req)
		if err != nil {
			fmt.Fprintf(stderr, "error: %s: %v\n", req.ID, err)
			_ = a.Close(ctx)
			return 1
		}
		fmt.Fprintf(stdout, "%-20s %-14s %v\n", req.ID, d.Outcome, d.Reasons)
	}
	if err := a.Close(ctx); err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}

	pemData, err := os.ReadFile(a.PubPath)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	pubs, err := audit.ParsePublicKeysPEM(pemData)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	rep, err := audit.Verify(a.Dir, pubs)
	if err != nil {
		fmt.Fprintln(stderr, "ledger INVALID:", err)
		return 1
	}
	fmt.Fprintf(stdout, "ledger valid: %d entries, %d checkpoint(s)\nverify: ghost-verify -key %s %s\n",
		rep.Entries, rep.Checkpoints, a.PubPath, a.Dir)
	return 0
}

func envOr(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}
