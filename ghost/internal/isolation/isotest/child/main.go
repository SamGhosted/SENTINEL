//go:build unix

// Command child is the engine child program of the isolation tests: built
// statically (CGO_ENABLED=0) so that it can run in an empty root.
package main

import "github.com/SamGhosted/SENTINEL/ghost/internal/isolation/isotest"
import "github.com/SamGhosted/SENTINEL/ghost/internal/isolation"

func main() {
	isolation.MaybeRunChild(isotest.Registry())
}
