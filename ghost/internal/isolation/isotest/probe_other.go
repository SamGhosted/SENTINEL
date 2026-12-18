// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//go:build unix && !linux

package isotest

func confinementProbe(string, map[string]string) map[string]string {
	return map[string]string{"probe": "failed: Linux only"}
}
