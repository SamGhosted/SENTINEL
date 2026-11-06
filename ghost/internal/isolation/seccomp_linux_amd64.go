//go:build linux && amd64

package isolation

const (
	sysSeccomp = 317        // seccomp(2)
	auditArch  = 0xc000003e // AUDIT_ARCH_X86_64
	x32Bit     = 0x40000000 // __X32_SYSCALL_BIT: x32 calls are killed
)
