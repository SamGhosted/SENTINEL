// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/SamGhosted/SENTINEL/ghost/internal/apispec"
)

// cmdAPISpec reads an API description (OpenAPI 3, Swagger 2 or Postman) and
// prints its endpoint inventory and a test plan that feeds autorun's
// -web-paths and -sqltime-params (E28). It never reaches the network.
func cmdAPISpec(args []string, stdout, stderr io.Writer) int {
	fs := newFlags("apispec", stderr)
	in := fs.String("in", "", "API description file (OpenAPI/Swagger JSON or YAML, or Postman collection); - for standard input")
	format := fs.String("format", "text", "output: text, json (inventory) or autorun (flags for ghostd autorun)")
	if fs.Parse(args) != nil {
		return exitUsage
	}
	if *in == "" {
		fmt.Fprintln(stderr, "apispec: -in is required")
		return exitUsage
	}
	var raw []byte
	var err error
	if *in == "-" {
		raw, err = io.ReadAll(io.LimitReader(os.Stdin, apispec.MaxDoc+1))
	} else {
		raw, err = os.ReadFile(*in) // #nosec G304 -- the operator's own file
	}
	if err != nil {
		return fail(stderr, err)
	}
	inv, err := apispec.Parse(raw)
	if err != nil {
		return fail(stderr, err)
	}
	plan := inv.Plan()
	switch *format {
	case "json":
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(map[string]any{"inventory": inv, "plan": plan})
	case "autorun":
		if len(plan.Paths) > 0 {
			fmt.Fprintf(stdout, "-web-paths %s\n", strings.Join(plan.Paths, ","))
		}
		if len(plan.SQLTime) > 0 {
			fmt.Fprintf(stdout, "-sqltime-params %s\n", strings.Join(plan.SQLTime, ","))
		}
	default:
		fmt.Fprintf(stdout, "API : %s (%s) — %d point(s) d'accès\n", inv.Title, inv.Format, len(inv.Endpoints))
		fmt.Fprintf(stdout, "  %d chemin(s) interrogeable(s), %d paramètre(s) à tester (injection SQL)\n", len(plan.Paths), len(plan.SQLTime))
		if len(plan.NoAuth) > 0 {
			fmt.Fprintf(stdout, "\nPoints d'accès SANS authentification déclarée (%d) — à vérifier (contrôle d'accès) :\n", len(plan.NoAuth))
			for _, e := range plan.NoAuth {
				fmt.Fprintf(stdout, "  • %s\n", e)
			}
		}
		if len(plan.BOLAReview) > 0 {
			fmt.Fprintf(stdout, "\nPoints d'accès avec un identifiant d'objet (%d) — à revoir pour BOLA/IDOR :\n", len(plan.BOLAReview))
			for _, e := range plan.BOLAReview {
				fmt.Fprintf(stdout, "  • %s\n", e)
			}
		}
		fmt.Fprintf(stdout, "\nPour une évaluation : ghostd apispec -in %s -format autorun\n", *in)
	}
	return exitOK
}
