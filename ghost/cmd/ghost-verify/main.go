// Command ghost-verify independently verifies an exported GHOST audit ledger
// (docs/ghost/ARCHITECTURE.md §6.3). It trusts nothing but the public key file
// it is given.
//
// Usage:
//
//	ghost-verify -key pub.pem [-anchor anchors.jsonl] LEDGER_DIR
//	ghost-verify -key pub.pem -proof proof.json
//
// -anchor names a file of checkpoints kept outside GHOST (one JSON object per
// line, as returned by the ledger). Each must be present, unchanged, in the
// ledger: this is what reveals a truncated or rewritten history.
//
// Exit codes: 0 valid, 1 invalid (tampering, wrong key, malformed proof or
// anchor), 2 usage or I/O error.
package main

import (
	"bufio"
	"bytes"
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

	// maxInput bounds every file read whole, so a hostile input cannot
	// exhaust memory.
	maxInput = 4 << 20
)

// readBounded reads a whole file of at most maxInput bytes.
func readBounded(path string) ([]byte, error) {
	f, err := os.Open(path) // #nosec G304 -- the path is the user's argument
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, maxInput+1))
	if err == nil && len(b) > maxInput {
		err = fmt.Errorf("%s: larger than %d bytes", path, maxInput)
	}
	return b, err
}

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("ghost-verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	keyPath := fs.String("key", "", "PEM file with one or more Ed25519 public keys (required)")
	proofPath := fs.String("proof", "", "verify this inclusion proof (JSON) instead of a ledger directory")
	anchorPath := fs.String("anchor", "", "file of externally anchored checkpoints (JSON Lines) the ledger must contain")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "usage: ghost-verify -key pub.pem [-anchor anchors.jsonl] LEDGER_DIR\n       ghost-verify -key pub.pem -proof proof.json")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if *keyPath == "" || (*proofPath == "") == (fs.NArg() != 1) || (*proofPath != "" && *anchorPath != "") {
		fs.Usage()
		return exitUsage
	}
	pemData, err := readBounded(*keyPath)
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
	var anchors []audit.Checkpoint
	if *anchorPath != "" {
		b, err := readBounded(*anchorPath)
		if err != nil {
			fmt.Fprintln(stderr, "error:", err)
			return exitUsage
		}
		if anchors, err = parseAnchors(b); err != nil {
			return fail(err, stdout, stderr)
		}
	}
	rep, err := audit.VerifyAnchored(fs.Arg(0), keys, anchors)
	if err != nil {
		return fail(err, stdout, stderr)
	}
	fmt.Fprintf(stdout, "VALID: %d entries, %d signed checkpoints verified, %d external anchors matched\n",
		rep.Entries, rep.Checkpoints, rep.Anchors)
	if rep.Entries == 0 {
		fmt.Fprintln(stdout, "WARNING: the ledger is empty. If it should not be, it has been replaced or erased.")
	}
	if rep.Anchors == 0 {
		fmt.Fprintln(stdout, "WARNING: no external anchor given (-anchor); a history truncated together with its\n"+
			"         checkpoints cannot be detected without one.")
	}
	if rep.UnanchoredEntries > 0 {
		fmt.Fprintf(stdout, "WARNING: the last %d entries (seq %d..%d) are not covered by any signed checkpoint;\n"+
			"         their removal would be undetectable. Compare with your externally anchored copy.\n",
			rep.UnanchoredEntries, rep.CheckpointedThrough+1, rep.Entries)
	}
	return exitValid
}

func verifyProof(path string, keys []ed25519.PublicKey, stdout, stderr io.Writer) int {
	b, err := readBounded(path)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return exitUsage
	}
	var p audit.InclusionProof
	if err := json.Unmarshal(b, &p); err != nil {
		// A proof that does not parse proves nothing: report it as invalid.
		fmt.Fprintln(stdout, "INVALID: cannot read proof:", err)
		return exitInvalid
	}
	if err := audit.VerifyInclusion(p, keys); err != nil {
		return fail(err, stdout, stderr)
	}
	ev, err := json.Marshal(p.Entry.Event)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return exitUsage
	}
	// Print the verified event itself: the claim is about this content only.
	fmt.Fprintf(stdout, "VALID: entry %d is included in checkpoint %d..%d signed by %s\nEVENT: %s\n",
		p.Entry.Seq, p.Checkpoint.FirstSeq, p.Checkpoint.LastSeq, p.Checkpoint.KeyID, ev)
	return exitValid
}

// parseAnchors reads one checkpoint per non-empty line.
func parseAnchors(b []byte) ([]audit.Checkpoint, error) {
	var out []audit.Checkpoint
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(nil, maxInput)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var c audit.Checkpoint
		if err := json.Unmarshal(line, &c); err != nil {
			return nil, fmt.Errorf("%w: anchor %d: %v", audit.ErrInvalid, len(out)+1, err)
		}
		out = append(out, c)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%w: anchor file contains no checkpoint", audit.ErrInvalid)
	}
	return out, nil
}

func fail(err error, stdout, stderr io.Writer) int {
	if errors.Is(err, audit.ErrInvalid) {
		fmt.Fprintln(stdout, "INVALID:", err)
		return exitInvalid
	}
	fmt.Fprintln(stderr, "error:", err)
	return exitUsage
}
