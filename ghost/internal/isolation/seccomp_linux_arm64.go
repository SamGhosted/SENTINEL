//go:build linux && arm64

package isolation

const (
	sysSeccomp = 277        // seccomp(2)
	auditArch  = 0xc00000b7 // AUDIT_ARCH_AARCH64
	x32Bit     = 0          // no such thing on arm64
)
