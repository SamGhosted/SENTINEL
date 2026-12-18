// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//go:build !windows

package wininv

// Collect takes the inventory (Windows only).
func Collect() (Inventory, error) { return Inventory{}, ErrUnsupported }
