// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/app"
	"github.com/SamGhosted/SENTINEL/ghost/internal/assistant"
	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/catalog"
	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
	"github.com/SamGhosted/SENTINEL/ghost/internal/report"
)

// cmdReport builds a client report (R1) from an exported findings set. It is
// offline: it reads a file (or standard input) and writes a file (or standard
// output); nothing is sent anywhere. The report carries the methodology
// coverage map (R2) so the reader sees what the assessment did and did not
// cover. With -key, the report is additionally sealed (-format sealed): a
// signed, independently verifiable deliverable ("ghostd report-verify"),
// standard Ed25519 only, reusing the same key machinery as the audit ledger
// (internal/audit) -- a key file given here is normally the very same one an
// instance's "ghostd serve"/"ghostd assess" already signs its ledger with,
// so the deliverable ties back to that instance's own trust root.
func cmdReport(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := newFlags("report", stderr)
	in := fs.String("in", "", "findings set `file` (json, as \"findings export -format json\" writes); - for standard input")
	format := fs.String("format", "markdown", "output `format`: markdown, json or sealed (signed; needs -key)")
	out := fs.String("out", "", "write to this `file` (created, mode 0600); default standard output")
	title := fs.String("title", "", "report `title`")
	scope := fs.String("scope", "", "scope `description` (what was assessed)")
	key := fs.String("key", "", "sign the report with the Ed25519 key at this `file` (created if missing); required for -format sealed, normally the same key an instance's ledger is signed with")
	explain := fs.String("explain", "", "also print a plain-French summary for an audience: direction or technique (E33, level 1, no AI model)")
	if fs.Parse(args) != nil || fs.NArg() != 0 {
		return exitUsage
	}
	if *format != "markdown" && *format != "json" && *format != "sealed" {
		fmt.Fprintf(stderr, "unknown format %q (markdown, json or sealed)\n", *format)
		return exitUsage
	}
	if *format == "sealed" && *key == "" {
		fmt.Fprintln(stderr, "report -format sealed needs -key FILE (the key to sign with)")
		return exitUsage
	}
	raw, err := readSource(*in, stdin)
	if err != nil {
		return fail(stderr, err)
	}
	var set finding.Set
	if err := json.Unmarshal(raw, &set); err != nil {
		return fail(stderr, fmt.Errorf("not a findings set (expected the json of \"findings export\"): %w", err))
	}
	cov := catalog.Coverage(catalog.Catalog())
	now := time.Now().UTC()
	rep, err := report.Build(report.Options{
		Title: *title, Scope: *scope, GeneratedAt: now,
		Findings: set.Findings, Coverage: &cov,
	})
	if err != nil {
		return fail(stderr, err)
	}
	if *explain != "" {
		if *explain != assistant.Direction && *explain != assistant.Technique {
			fmt.Fprintf(stderr, "unknown -explain %q (direction or technique)\n", *explain)
			return exitUsage
		}
		fmt.Fprintln(stdout, "— Résumé ("+*explain+") —")
		fmt.Fprintln(stdout, assistant.Narrative(rep, *explain))
		fmt.Fprintln(stdout)
	}
	var b []byte
	switch *format {
	case "markdown":
		b = []byte(rep.RenderMarkdown())
	case "json":
		if b, err = rep.Marshal(); err != nil {
			return fail(stderr, err)
		}
	case "sealed":
		priv, created, err := app.LoadOrCreateKey(*key)
		if err != nil {
			return fail(stderr, fmt.Errorf("signing key: %w", err))
		}
		signer, err := audit.NewEd25519Signer(priv)
		if err != nil {
			return fail(stderr, err)
		}
		// Post-quantum hybrid seal (Ed25519 + ML-DSA-65, P9 A4): a report is
		// a long-lived proof.
		hk, err := audit.HybridFromEd25519(priv)
		if err != nil {
			return fail(stderr, err)
		}
		hs := audit.NewHybridSigner(hk)
		sealed, err := report.Seal(rep, hs, hs.PublicKeyBytes(), now)
		if err != nil {
			return fail(stderr, err)
		}
		if b, err = sealed.Marshal(); err != nil {
			return fail(stderr, err)
		}
		// The public key is not a secret; write it out next to the private
		// key so the operator always has what "ghostd report-verify -pub"
		// needs, whether or not an instance's own ledger-pub.pem exists
		// (same key, same file either way: deterministic, safe to refresh).
		pubPath := *key + ".pub.pem"
		pemPub, err := audit.MarshalPublicKeyPEM(signer.Public())
		if err != nil {
			return fail(stderr, err)
		}
		pemPub = append(pemPub, audit.MarshalHybridPublicKeyPEM(hs.Public())...)
		if err := os.WriteFile(pubPath, pemPub, 0o644); err != nil { // #nosec G306 -- a public key, not a secret
			return fail(stderr, fmt.Errorf("writing public key: %w", err))
		}
		verb := "signed"
		if created {
			verb = "signed with a newly created key"
		}
		fmt.Fprintf(stderr, "%s (key id %s); public key at %s -- keep it to verify this and future reports (\"ghostd report-verify -pub %s\")\n",
			verb, hs.KeyID(), pubPath, pubPath)
	}
	if err := emit(*out, b, stdout); err != nil {
		return fail(stderr, err)
	}
	return exitOK
}

// cmdReportVerify checks a sealed report (-format sealed above) against a
// public key the operator already trusts -- never against a key the sealed
// document itself claims: -pub must be given, normally the same
// ledger-pub.pem "ghostd verify" uses for the instance that produced it (or
// a PEM holding both an old and a new key, across a rotation). On success it
// prints the verified report (the exact bytes that were signed) and exits 0;
// on any failure it exits non-zero and prints nothing of the report.
func cmdReportVerify(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := newFlags("report-verify", stderr)
	in := fs.String("in", "", "sealed report `file` (json, as \"report -format sealed\" writes); - for standard input")
	pub := fs.String("pub", "", "trusted public key(s) `file` (PEM, as \"ghostd verify\" uses); required")
	format := fs.String("format", "markdown", "verified report output `format`: markdown or json")
	out := fs.String("out", "", "write the verified report to this `file`; default standard output")
	if fs.Parse(args) != nil || fs.NArg() != 0 {
		return exitUsage
	}
	if *pub == "" {
		fmt.Fprintln(stderr, "report-verify needs -pub FILE (the public key(s) you trust; never taken from the sealed document itself)")
		return exitUsage
	}
	if *format != "markdown" && *format != "json" {
		fmt.Fprintf(stderr, "unknown format %q (markdown or json)\n", *format)
		return exitUsage
	}
	raw, err := readSource(*in, stdin)
	if err != nil {
		return fail(stderr, err)
	}
	sealed, err := report.UnmarshalSealed(raw)
	if err != nil {
		return fail(stderr, err)
	}
	pemData, err := os.ReadFile(*pub) // #nosec G304 -- the operator's own file
	if err != nil {
		return fail(stderr, fmt.Errorf("trusted key file: %w", err))
	}
	keys, err := audit.ParsePublicKeysPEM(pemData)
	if err != nil {
		return fail(stderr, fmt.Errorf("trusted key file: %w", err))
	}
	rep, err := report.VerifySealed(sealed, keys)
	if err != nil {
		return fail(stderr, fmt.Errorf("SIGNATURE DID NOT VERIFY: %w", err))
	}
	fmt.Fprintf(stderr, "signature verified: key %s, signed %s\n", sealed.KeyID, sealed.SignedAt)
	var b []byte
	if *format == "json" {
		if b, err = rep.Marshal(); err != nil {
			return fail(stderr, err)
		}
	} else {
		b = []byte(rep.RenderMarkdown())
	}
	if err := emit(*out, b, stdout); err != nil {
		return fail(stderr, err)
	}
	return exitOK
}

// cmdCoverage prints the methodology coverage map (R2): how much of the
// technique catalogue a GHOST engine performs today, by domain. Offline, no
// instance needed.
func cmdCoverage(args []string, stdout, stderr io.Writer) int {
	fs := newFlags("coverage", stderr)
	format := fs.String("format", "text", "output `format`: text or json")
	if fs.Parse(args) != nil || fs.NArg() != 0 {
		return exitUsage
	}
	cov := catalog.Coverage(catalog.Catalog())
	switch *format {
	case "json":
		b, err := cov.Marshal()
		if err != nil {
			return fail(stderr, err)
		}
		_, _ = stdout.Write(b)
		_, _ = stdout.Write([]byte("\n"))
	case "text":
		fmt.Fprintf(stdout, "Methodology coverage: %d/%d techniques covered, %d gap(s)\n\n",
			cov.Overall.Covered, cov.Overall.Total, cov.Overall.Gaps)
		domains := make([]string, 0, len(cov.ByDomain))
		for d := range cov.ByDomain {
			domains = append(domains, d)
		}
		sort.Strings(domains)
		for _, d := range domains {
			c := cov.ByDomain[d]
			fmt.Fprintf(stdout, "  %-16s %d/%d\n", d, c.Covered, c.Total)
		}
	default:
		fmt.Fprintf(stderr, "unknown format %q (text or json)\n", *format)
		return exitUsage
	}
	return exitOK
}

// readSource reads from a file, or from stdin when the path is empty or "-".
func readSource(path string, stdin io.Reader) ([]byte, error) {
	if path == "" || path == "-" {
		return io.ReadAll(stdin)
	}
	return os.ReadFile(path) // #nosec G304 -- the operator's own file path
}
