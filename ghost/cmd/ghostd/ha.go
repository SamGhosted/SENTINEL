// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package main

import (
	"fmt"
	"io"
	"os"

	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
)

// cmdHA: ghostd ha replicate -from LEDGER -to REPLICA -pub KEYS.pem
// copies the primary's ledger to the standby without re-signing; refused
// when the primary's history does not extend the replica's (B35).
func cmdHA(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] != "replicate" {
		return exitUsage
	}
	fl := newFlags("ha replicate", stderr)
	from := fl.String("from", "", "primary ledger directory")
	to := fl.String("to", "", "replica ledger directory")
	pub := fl.String("pub", "", "ledger public keys (PEM)")
	if fl.Parse(args[1:]) != nil || fl.NArg() != 0 || *from == "" || *to == "" || *pub == "" {
		return exitUsage
	}
	b, err := os.ReadFile(*pub) // #nosec G304 -- operator-supplied key file
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	keys, err := audit.ParseLedgerKeysPEM(b)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	r, err := audit.Replicate(*from, *to, keys)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	fmt.Fprintf(stdout, "réplique à jour : %d → %d entrées, %d points de contrôle\n", r.Before, r.After, r.Checkpoints)
	return exitOK
}
