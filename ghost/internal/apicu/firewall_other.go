//go:build !linux

package apicu

import "errors"

// The kernel firewall (host firewall and gateway mode) is nftables, only on
// Linux. Elsewhere the plans are still checked and rendered, but applying
// one is refused (roadmap C9).
var errNoKernelFirewall = errors.New("apicu: the kernel firewall (nftables) is only available on Linux")

// Apply is refused outside Linux.
func (h HostFirewall) Apply() error { return errNoKernelFirewall }

// RemoveHostFirewall is refused outside Linux.
func RemoveHostFirewall() error { return errNoKernelFirewall }

// Apply is refused outside Linux.
func (g Gateway) Apply() error { return errNoKernelFirewall }

// RemoveGateway is refused outside Linux.
func RemoveGateway() error { return errNoKernelFirewall }
