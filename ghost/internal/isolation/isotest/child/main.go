// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//go:build unix

// Command child is the engine child program of the isolation tests: built
// statically (CGO_ENABLED=0) so that it can run in an empty root.
package main

import "github.com/SamGhosted/SENTINEL/ghost/internal/isolation/isotest"
import "github.com/SamGhosted/SENTINEL/ghost/internal/isolation"

func main() {
	isolation.MaybeRunChild(isotest.Registry())
}
