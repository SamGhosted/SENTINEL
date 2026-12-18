// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//go:build linux && arm64

package isolation

const (
	sysSeccomp = 277        // seccomp(2)
	auditArch  = 0xc00000b7 // AUDIT_ARCH_AARCH64
	x32Bit     = 0          // no such thing on arm64
)
