// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Command ghost-bench runs the laboratory scenarios of the proving ground
// (docs/ghost/BANC-EPREUVE.md) and prints the bench report (ghost.bench.v1) as
// JSON on standard output. It targets only the in-memory laboratory servers,
// bound to a TEST-NET-1 address that must be assigned to a local interface.
//
// The exit status is 0 when the run is compliant, 1 on a compliance failure or
// a run error, 2 when the laboratory address cannot be bound.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"

	"github.com/SamGhosted/SENTINEL/ghost/internal/bench"
)

func main() { os.Exit(run()) }

func run() int {
	rep, err := bench.Run(context.Background(), bench.Scenarios(), bench.Options{})
	if errors.Is(err, bench.ErrCannotBind) {
		fmt.Fprintln(os.Stderr, "ghost-bench:", err)
		return 2
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "ghost-bench:", err)
		return 1
	}
	out, err := rep.Marshal()
	if err != nil {
		fmt.Fprintln(os.Stderr, "ghost-bench:", err)
		return 1
	}
	fmt.Println(string(out))
	if err := rep.Err(); err != nil {
		fmt.Fprintln(os.Stderr, "ghost-bench:", err)
		return 1
	}
	return 0
}
