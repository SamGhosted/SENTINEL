// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/ctl"
	"github.com/SamGhosted/SENTINEL/ghost/internal/integrity"
)

// cmdIntegrity records or verifies the fingerprint of an instance's files
// (E20). "record" writes a manifest of the running binary and the policy world
// (plus any extra files given) so later tampering is detected; "verify"
// re-checks them. selfcheck runs the same verification at every start.
func cmdIntegrity(_ context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: ghostd integrity record|verify [-data DIR] [-manifest FILE] [extra files...]")
		return exitUsage
	}
	sub := args[0]
	fs := newFlags("integrity "+sub, stderr)
	data := fs.String("data", envOr("GHOST_DATA_DIR", ".ghost-dev"), "data directory")
	manifest := fs.String("manifest", "", "manifest `file` (default DATA/"+integrity.ManifestFile+")")
	note := fs.String("note", "", "free-text label stored in the manifest (e.g. the version)")
	if err := fs.Parse(args[1:]); err != nil {
		return exitUsage
	}
	mp := *manifest
	if mp == "" {
		mp = filepath.Join(*data, integrity.ManifestFile)
	}

	// Default set: the running binary and the policy world. Extra files given
	// on the command line are added.
	self, err := integrity.SelfPath()
	if err != nil {
		return fail(stderr, fmt.Errorf("locating the running binary: %w", err))
	}
	paths := []string{self}
	if wp := filepath.Join(*data, ctl.WorldFile); fileExists(wp) {
		paths = append(paths, wp)
	}
	paths = append(paths, fs.Args()...)

	switch sub {
	case "record":
		m, err := integrity.Build(paths, *note, time.Now())
		if err != nil {
			return fail(stderr, err)
		}
		if err := m.Save(mp); err != nil {
			return fail(stderr, fmt.Errorf("writing manifest: %w", err))
		}
		fmt.Fprintf(stdout, "recorded %d file(s) in %s:\n", len(m.Entries), mp)
		for _, e := range m.Entries {
			fmt.Fprintf(stdout, "  %s  %s\n", e.SHA256[:16], e.Path)
		}
		return exitOK
	case "verify":
		m, err := integrity.Load(mp)
		if err != nil {
			return fail(stderr, err)
		}
		ch := m.Verify()
		if len(ch) == 0 {
			fmt.Fprintf(stdout, "ok: %d file(s) match the fingerprint recorded %s\n",
				len(m.Entries), m.Recorded.Format("2006-01-02 15:04 MST"))
			return exitOK
		}
		fmt.Fprintf(stderr, "ALERT: %d file(s) differ from the recorded fingerprint:\n", len(ch))
		for _, c := range ch {
			fmt.Fprintf(stderr, "  %s\n", c.String())
		}
		return 1
	default:
		fmt.Fprintf(stderr, "unknown subcommand %q (record or verify)\n", sub)
		return exitUsage
	}
}

func fileExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && !st.IsDir()
}
