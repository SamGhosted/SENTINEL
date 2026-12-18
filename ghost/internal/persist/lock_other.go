// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//go:build !unix

package persist

const noFollow = 0

// lockFile is a no-op where flock is unavailable: the caller must guarantee a
// single writer process.
func lockFile(string) (func(), error) { return func() {}, nil }
