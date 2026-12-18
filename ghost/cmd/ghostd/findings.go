// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/SamGhosted/SENTINEL/ghost/internal/ctl"
	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
)

// toolVersion is written in SARIF exports.
const toolVersion = "0.1.0"

// cmdFindings handles the common representation of results (§13): get the
// findings of a request, export them, compare two exports (re-test). Export
// and diff are offline: nothing is sent anywhere, the output is a file or
// standard output.
func cmdFindings(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: ghostd findings get|export|diff ...")
		return exitUsage
	}
	switch args[0] {
	case "get":
		return findingsGet(ctx, args[1:], stdin, stdout, stderr)
	case "export":
		return findingsExport(args[1:], stdin, stdout, stderr)
	case "diff":
		return findingsDiff(args[1:], stdout, stderr)
	}
	fmt.Fprintf(stderr, "unknown findings command %q\n", args[0])
	return exitUsage
}

// encode renders a set in a supported format.
func encode(set finding.Set, format string) ([]byte, error) {
	switch format {
	case "json":
		return set.Marshal()
	case "sarif":
		return set.SARIF(toolVersion)
	}
	return nil, fmt.Errorf("unknown format %q (json or sarif)", format)
}

// emit writes to a new file (never over an existing one: an earlier export is
// the baseline of a re-test) or to standard output.
func emit(out string, b []byte, stdout io.Writer) error {
	if out == "" || out == "-" {
		_, err := stdout.Write(b)
		return err
	}
	f, err := os.OpenFile(out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- the operator's file
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

func readSet(path string, stdin io.Reader) (finding.Set, error) {
	raw, err := readInput(path, stdin)
	if err != nil {
		return finding.Set{}, err
	}
	return finding.ParseSet(raw)
}

// findingsGet submits a request (the one authorized path) and writes the
// findings of its result. Submitting again the same request file, without
// id and created_at, is the re-test: the basis digest is the same.
// Exit codes are those of "submit" when the request was not executed.
func findingsGet(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := newFlags("findings get", stderr)
	c := addCommon(fs)
	in := fs.String("in", "", "request `file` (JSON), or - for standard input")
	as := fs.String("as", "", "requester (an operator of the mandate)")
	format := fs.String("format", "json", "json or sarif")
	out := fs.String("out", "", "write to this new `file` (default standard output)")
	if fs.Parse(args) != nil || fs.NArg() != 0 {
		return exitUsage
	}
	if *format != "json" && *format != "sarif" {
		return fail(stderr, fmt.Errorf("unknown format %q (json or sarif)", *format))
	}
	raw, err := readInput(*in, stdin)
	if err != nil {
		return fail(stderr, err)
	}
	req, err := requestFile(raw)
	if err != nil {
		return fail(stderr, err)
	}
	data, code := call(ctx, c, ctl.OpSubmit, *as, req, io.Discard, stderr)
	if code != exitOK {
		return code
	}
	var res ctl.SubmitResult
	if err := json.Unmarshal(data, &res); err != nil {
		return fail(stderr, err)
	}
	switch res.Status {
	case "executed":
	case "denied":
		fmt.Fprintln(stderr, "denied: no findings")
		return exitDenied
	case "awaiting_approval":
		fmt.Fprintln(stderr, "awaiting approval: no findings yet; see `ghostd approval`")
		return exitApproval
	default:
		return exitError
	}
	if res.Result == nil || res.Result.Findings == nil {
		msg := "this engine produces no findings"
		if res.Result != nil && res.Result.FindingsError != "" {
			msg = res.Result.FindingsError
		}
		return fail(stderr, errors.New(msg))
	}
	b, err := encode(*res.Result.Findings, *format)
	if err != nil {
		return fail(stderr, err)
	}
	if err := emit(*out, b, stdout); err != nil {
		return fail(stderr, err)
	}
	return exitOK
}

// findingsExport converts a findings file (json) to another format, offline.
func findingsExport(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := newFlags("findings export", stderr)
	in := fs.String("in", "", "findings `file` (format ghost.findings/v1), or - for standard input")
	format := fs.String("format", "sarif", "json or sarif")
	out := fs.String("out", "", "write to this new `file` (default standard output)")
	if fs.Parse(args) != nil || fs.NArg() != 0 {
		return exitUsage
	}
	set, err := readSet(*in, stdin)
	if err != nil {
		return fail(stderr, err)
	}
	b, err := encode(set, *format)
	if err != nil {
		return fail(stderr, err)
	}
	if err := emit(*out, b, stdout); err != nil {
		return fail(stderr, err)
	}
	return exitOK
}

// findingsDiff compares two exports of the same demand (re-test).
func findingsDiff(args []string, stdout, stderr io.Writer) int {
	fs := newFlags("findings diff", stderr)
	before := fs.String("before", "", "earlier findings `file`")
	after := fs.String("after", "", "later findings `file`")
	if fs.Parse(args) != nil || fs.NArg() != 0 {
		return exitUsage
	}
	// Two inputs: both must be files (standard input holds at most one).
	if *before == "-" || *after == "-" {
		return fail(stderr, errors.New("-before and -after must each name a file"))
	}
	a, err := readSet(*before, nil)
	if err != nil {
		return fail(stderr, err)
	}
	b, err := readSet(*after, nil)
	if err != nil {
		return fail(stderr, err)
	}
	cmp, err := finding.Compare(a, b)
	if err != nil {
		return fail(stderr, err)
	}
	raw, err := cmp.Marshal()
	if err != nil {
		return fail(stderr, err)
	}
	_, _ = stdout.Write(raw)
	return exitOK
}
