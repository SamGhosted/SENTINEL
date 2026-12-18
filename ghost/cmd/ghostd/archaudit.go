// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/archaudit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/netmap"
)

// cmdArchAudit audits an architecture (E22), offline: from a model, a
// draw.io export and/or network maps; writes the report, the diagram and
// the completed model.
func cmdArchAudit(_ context.Context, args []string, stdout, stderr io.Writer) int {
	fs := newFlags("archaudit", stderr)
	model := fs.String("model", "", "architecture model (ghost.architecture.v1), corrected by the auditor")
	drawio := fs.String("drawio", "", "or a draw.io export (uncompressed XML)")
	maps := fs.String("netmap", "", "network maps of ghostd assess, comma-separated: the devices are placed in the zones")
	org := fs.String("org", "", "organisation")
	out := fs.String("out", "", "report (Markdown) `file`; default standard output")
	svg := fs.String("svg", "", "diagram (SVG) `file`")
	save := fs.String("save-model", "", "write the completed model to this `file` (to correct and run again)")
	if fs.Parse(args) != nil || fs.NArg() != 0 {
		return exitUsage
	}
	var m archaudit.Model
	switch {
	case *model != "":
		raw, err := os.ReadFile(*model) // #nosec G304 G703 -- the auditor's file
		if err != nil {
			return fail(stderr, err)
		}
		if m, err = archaudit.Parse(raw); err != nil {
			return fail(stderr, err)
		}
	case *drawio != "":
		raw, err := os.ReadFile(*drawio) // #nosec G304 G703 -- the auditor's file
		if err != nil {
			return fail(stderr, err)
		}
		if m, err = archaudit.DrawIO(raw, *org); err != nil {
			return fail(stderr, err)
		}
	}
	if *org != "" {
		m.Org = *org
	}
	var ms []netmap.Map
	for _, p := range splitList(*maps) {
		raw, err := os.ReadFile(p) // #nosec G304 G703 -- the auditor's file
		if err != nil {
			return fail(stderr, err)
		}
		var mp netmap.Map
		if err := json.Unmarshal(raw, &mp); err != nil {
			return fail(stderr, fmt.Errorf("%s: not a network map", p))
		}
		ms = append(ms, mp)
	}
	m = archaudit.FromMap(m, ms...)
	if err := m.Check(); err != nil {
		return fail(stderr, err)
	}
	r := archaudit.Audit(m)
	write := func(path, content string) error {
		return os.WriteFile(path, []byte(content), 0o600) // #nosec G703 -- the auditor's output file
	}
	if *svg != "" {
		if err := write(*svg, archaudit.SVG(m, r.Gaps)); err != nil {
			return fail(stderr, err)
		}
	}
	if *save != "" {
		b, _ := json.MarshalIndent(m, "", "  ")
		if err := write(*save, string(b)); err != nil {
			return fail(stderr, err)
		}
	}
	rep := archaudit.Report(m, r, time.Now())
	if *out == "" {
		fmt.Fprint(stdout, rep)
		return exitOK
	}
	if err := write(*out, rep); err != nil {
		return fail(stderr, err)
	}
	fmt.Fprintf(stdout, "%d écart(s) ; rapport : %s\n", len(r.Gaps), *out)
	return exitOK
}
