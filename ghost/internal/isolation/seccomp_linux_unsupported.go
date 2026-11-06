//go:build linux && !amd64 && !arm64

package isolation

import "errors"

// The filter is only written for amd64 and arm64: elsewhere the child refuses
// to run (confineSyscalls fails), so the execution is refused.
const (
	sysSeccomp = 0
	auditArch  = 0
	x32Bit     = 0
)

func childFilter() ([]bpfInsn, error) {
	return nil, errors.New("seccomp: architecture not supported")
}
