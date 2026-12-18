// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/SamGhosted/SENTINEL/ghost/internal/app"
	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
	"github.com/SamGhosted/SENTINEL/ghost/internal/hostaudit"
)

// hostAuditLedgerDir is the sub-directory of -data holding the journal of
// local host audits. It is a ledger of its own (same format, verifiable with
// ghost-verify), so an audit never needs the running core.
const hostAuditLedgerDir = "hostaudit-ledger"

// cmdHostAudit inventories the LOCAL machine, read-only (docs/ghost/AUDIT-HOTE.md).
// It runs in this process (it must read the host, so it does not go through
// the network-less engine isolation), but it is framed: it needs an explicit
// ownership confirmation and an operator name, and it journals a "start"
// entry BEFORE reading anything (fail closed: a ledger that cannot be opened
// or written stops the audit).
func cmdHostAudit(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := newFlags("host-audit", stderr)
	format := fs.String("format", "text", "output `format`: text, json (evidence) or findings (findings set, for \"ghostd report\")")
	out := fs.String("out", "", "write to this `file` (created, mode 0600); default standard output")
	data := fs.String("data", envOr("GHOST_DATA_DIR", ".ghost-dev"), "directory for the journal (ledger) and the public key")
	key := fs.String("key", os.Getenv("GHOST_SIGNING_KEY_FILE"), "journal signing key `file` (created if missing); default DATA/dev-signing.key")
	ephemeral := fs.Bool("ephemeral-key", false, "use an in-memory signing key (the journal is then not verifiable later)")
	operator := fs.String("operator", "", "name of the operator who authorizes the audit (required)")
	own := fs.Bool("i-own-this-machine", false, "confirm that you own or administer this machine and authorize a read-only audit of it (required)")
	maxEntries := fs.Int("max-entries", 0, "bound on the entries of each section (default 5000)")
	if fs.Parse(args) != nil || fs.NArg() != 0 || (*ephemeral && *key != "") {
		return exitUsage
	}
	if *format != "text" && *format != "json" && *format != "findings" {
		fmt.Fprintf(stderr, "unknown format %q (text, json or findings)\n", *format)
		return exitUsage
	}
	if !*own || *operator == "" {
		fmt.Fprintf(stderr, "refused: host-audit reads this machine and needs an explicit authorization: -i-own-this-machine -operator NAME\n(%s)\n", hostaudit.OwnershipStatement)
		return exitUsage
	}
	led, pubPath, err := openHostAuditLedger(*data, *key, *ephemeral)
	if err != nil {
		return fail(stderr, fmt.Errorf("journal unavailable, nothing read: %w", err))
	}
	data2, rep, err := hostaudit.Run(ctx, hostaudit.Options{
		OwnershipConfirmed: true, Operator: *operator, Journal: led, MaxEntries: *maxEntries,
	})
	if err == nil {
		// Seal the entries with a signed checkpoint, as the core does on close.
		_, err = led.Checkpoint(ctx)
	}
	if cerr := led.Close(); err == nil && cerr != nil {
		err = cerr
	}
	if err != nil {
		return fail(stderr, err)
	}
	var b []byte
	switch *format {
	case "json":
		b = data2
	case "text":
		b = []byte(hostaudit.RenderText(rep))
	default:
		batch, err := hostaudit.Findings(data2)
		if err != nil {
			return fail(stderr, err)
		}
		basis := sha256.Sum256([]byte("ghost.hostaudit.demand\x00local-host"))
		set, err := finding.NewSet(finding.Source{
			Engine: hostaudit.Name, Technique: hostaudit.Technique, Targets: []string{"local-host"}, Basis: hex.EncodeToString(basis[:]),
		}, batch)
		if err != nil {
			return fail(stderr, err)
		}
		if b, err = set.Marshal(); err != nil {
			return fail(stderr, err)
		}
	}
	if err := emit(*out, b, stdout); err != nil {
		return fail(stderr, err)
	}
	if pubPath != "" {
		fmt.Fprintf(stderr, "journal: %s (verify: ghost-verify -key %s %s)\n", filepath.Join(*data, hostAuditLedgerDir), pubPath, filepath.Join(*data, hostAuditLedgerDir))
	}
	return exitOK
}

// openHostAuditLedger opens (or creates) the journal of host audits, signed by
// the development key (or an in-memory one).
func openHostAuditLedger(data, keyPath string, ephemeral bool) (*audit.FileLedger, string, error) {
	var priv ed25519.PrivateKey
	var err error
	if ephemeral {
		if _, priv, err = ed25519.GenerateKey(rand.Reader); err != nil {
			return nil, "", err
		}
	} else {
		if keyPath == "" {
			keyPath = filepath.Join(data, "dev-signing.key")
		}
		if priv, _, err = app.LoadOrCreateKey(keyPath); err != nil {
			return nil, "", err
		}
	}
	signer, err := audit.NewEd25519Signer(priv)
	if err != nil {
		return nil, "", err
	}
	if err := os.MkdirAll(data, 0o700); err != nil {
		return nil, "", err
	}
	led, err := audit.OpenFileLedger(filepath.Join(data, hostAuditLedgerDir), audit.Options{Signer: signer})
	if err != nil {
		return nil, "", err
	}
	pubPath := ""
	if !ephemeral {
		pemPub, err := audit.MarshalPublicKeyPEM(signer.Public())
		if err != nil {
			_ = led.Close()
			return nil, "", err
		}
		pubPath = filepath.Join(data, "hostaudit-ledger-pub.pem")
		if err := os.WriteFile(pubPath, pemPub, 0o644); err != nil { // #nosec G306 G703 -- public key meant to be shared; the path is under the operator's own -data directory
			_ = led.Close()
			return nil, "", errors.Join(err)
		}
	}
	return led, pubPath, nil
}
