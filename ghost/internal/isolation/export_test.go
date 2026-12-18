// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//go:build unix

package isolation

// WithModesForTest returns c restricted to the given isolation modes, tried in
// order (the default tries every mode the platform has).
func WithModesForTest(c Config, modes ...string) Config {
	c.modes = append([]string{}, modes...)
	return c
}

// The isolated modes, for the tests that force one.
const (
	ModeNetNSForTest     = modeNetNS
	ModeUserNetNSForTest = modeUserNetNS
)
