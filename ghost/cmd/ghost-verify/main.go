// Command ghost-verify independently verifies an exported GHOST audit ledger
// (docs/ghost/ARCHITECTURE.md §6.3). It trusts nothing but the public key file
// it is given.
//
// Usage:
//
//	ghost-verify -key pub.pem LEDGER_DIR
//	ghost-verify -key pub.pem -proof proof.json
//
// Exit codes: 0 valid, 1 invalid (tampering or wrong key), 2 usage or I/O error.
package main

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
)

const (
	exitValid   = 0
	exitInvalid = 1
	exitUsage   = 2
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("ghost-verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	keyPath := fs.String("key", "", "PEM file with one or more Ed25519 public keys (required)")
	proofPath := fs.String("proof", "", "verify this inclusion proof (JSON) instead of a ledger directory")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "usage: ghost-verify -key pub.pem LEDGER_DIR\n       ghost-verify -key pub.pem -proof proof.json")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if *keyPath == "" || (*proofPath == "") == (fs.NArg() != 1) {
		fs.Usage()
		return exitUsage
	}
	pemData, err := os.ReadFile(*keyPath)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return exitUsage
	}
	keys, err := audit.ParsePublicKeysPEM(pemData)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return exitUsage
	}

	if *proofPath != "" {
		return verifyProof(*proofPath, keys, stdout, stderr)
	}
	rep, err := audit.Verify(fs.Arg(0), keys)
	if err != nil {
		return fail(err, stdout, stderr)
	}
	fmt.Fprintf(stdout, "VALID: %d entries, %d signed checkpoints verified\n", rep.Entries, rep.Checkpoints)
	if rep.UnanchoredEntries > 0 {
		fmt.Fprintf(stdout, "WARNING: the last %d entries (seq %d..%d) are not covered by any signed checkpoint;\n"+
			"         their removal would be undetectable. Compare with your externally anchored copy.\n",
			rep.UnanchoredEntries, rep.CheckpointedThrough+1, rep.Entries)
	}
	return exitValid
}

func verifyProof(path string, keys []ed25519.PublicKey, stdout, stderr io.Writer) int {
	b, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return exitUsage
	}
	var p audit.InclusionProof
	if err := json.Unmarshal(b, &p); err != nil {
		fmt.Fprintln(stderr, "error: cannot read proof:", err)
		return exitUsage
	}
	if err := audit.VerifyInclusion(p, keys); err != nil {
		return fail(err, stdout, stderr)
	}
	fmt.Fprintf(stdout, "VALID: entry %d is included in checkpoint %d..%d signed by %s\n",
		p.Entry.Seq, p.Checkpoint.FirstSeq, p.Checkpoint.LastSeq, p.Checkpoint.KeyID)
	return exitValid
}

func fail(err error, stdout, stderr io.Writer) int {
	if errors.Is(err, audit.ErrInvalid) {
		fmt.Fprintln(stdout, "INVALID:", err)
		return exitInvalid
	}
	fmt.Fprintln(stderr, "error:", err)
	return exitUsage
}
