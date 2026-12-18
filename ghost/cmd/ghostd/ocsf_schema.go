// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/ocsf"
)

// cmdOCSFSchema checks GHOST's OCSF output against an official OCSF schema
// export (B13): every sample event is converted and validated; any
// difference fails the command. With -trim, it also writes the trimmed
// copy embedded in the ocsf package.
func cmdOCSFSchema(args []string, stdout, stderr io.Writer) int {
	fs := newFlags("ocsf-schema", stderr)
	in := fs.String("schema", "", "official OCSF schema export (https://schema.ocsf.io/"+ocsf.Version+"/export/schema)")
	trim := fs.String("trim", "", "also write the trimmed schema to this `file`")
	if fs.Parse(args) != nil || fs.NArg() != 0 || *in == "" {
		return exitUsage
	}
	raw, err := os.ReadFile(*in) // #nosec G304 G703 -- file named by the operator on the command line
	if err != nil {
		return fail(stderr, err)
	}
	s, err := ocsf.LoadSchema(bytes.NewReader(raw))
	if err != nil {
		return fail(stderr, err)
	}
	if s.Version != ocsf.Version {
		return fail(stderr, fmt.Errorf("schema %s, GHOST emits OCSF %s", s.Version, ocsf.Version))
	}
	bad := 0
	for _, e := range ocsf.Samples() {
		r, _ := ocsf.Convert(e)
		n, err := ocsf.Normalize(r)
		if err != nil {
			return fail(stderr, err)
		}
		for _, is := range s.Validate(n) {
			bad++
			fmt.Fprintf(stdout, "%s (%v): %s\n", e.Action, r["class_uid"], is)
		}
	}
	if *trim != "" {
		b, err := json.Marshal(s.Trim(ocsf.Classes()))
		if err != nil {
			return fail(stderr, err)
		}
		if err := os.WriteFile(*trim, append(b, '\n'), 0o600); err != nil { // #nosec G703 -- file named by the operator
			return fail(stderr, err)
		}
	}
	fmt.Fprintf(stdout, "%d sample event(s) checked against OCSF %s: %d difference(s)\n", len(ocsf.Samples()), s.Version, bad)
	if bad > 0 {
		return 1
	}
	return 0
}
