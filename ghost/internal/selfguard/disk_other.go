// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//go:build !(linux || darwin || freebsd)

package selfguard

func diskSpace(string) (uint64, uint64, bool) { return 0, 0, false }
