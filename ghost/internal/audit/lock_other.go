// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//go:build !unix

package audit

// lockDir is a no-op where flock is unavailable: on these platforms the
// caller must guarantee a single writer process.
func lockDir(string) (func(), error) { return func() {}, nil }

// noFollow is unavailable here; listSegments still rejects non-regular
// segment files.
const noFollow = 0
