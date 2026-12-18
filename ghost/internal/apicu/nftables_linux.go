// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//go:build linux

package apicu

import (
	"net/netip"
	"slices"

	"github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"
)

func ifname(n string) []byte {
	b := make([]byte, 16)
	copy(b, n)
	return b
}

func acceptEstablished() []expr.Any {
	return []expr.Any{
		&expr.Ct{Register: 1, SourceRegister: false, Key: expr.CtKeySTATE},
		&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 4,
			Mask: binaryutil.NativeEndian.PutUint32(expr.CtStateBitESTABLISHED | expr.CtStateBitRELATED), Xor: binaryutil.NativeEndian.PutUint32(0)},
		&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: binaryutil.NativeEndian.PutUint32(0)},
		&expr.Verdict{Kind: expr.VerdictAccept},
	}
}

func acceptIface(key expr.MetaKey, name string) []expr.Any {
	return []expr.Any{
		&expr.Meta{Key: key, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: ifname(name)},
		&expr.Verdict{Kind: expr.VerdictAccept},
	}
}

func acceptProto(proto byte) []expr.Any {
	return []expr.Any{
		&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{proto}},
		&expr.Verdict{Kind: expr.VerdictAccept},
	}
}

// portMatch matches an L4 protocol and destination port (or source port
// when src is set, for DNS answers).
func portMatch(proto byte, port uint16) []expr.Any {
	return []expr.Any{
		&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{proto}},
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binaryutil.BigEndian.PutUint16(port)},
	}
}

// addrMatch matches the source (src) or destination address against a range.
func addrMatch(p netip.Prefix, src bool) []expr.Any {
	p = p.Masked()
	var family byte = unix.NFPROTO_IPV4
	off, size := uint32(16), uint32(4)
	if src {
		off = 12
	}
	if p.Addr().Is6() {
		family, size, off = unix.NFPROTO_IPV6, 16, 24
		if src {
			off = 8
		}
	}
	mask := make([]byte, size)
	for i := 0; i < p.Bits(); i++ {
		mask[i/8] |= 0x80 >> (i % 8)
	}
	return []expr.Any{
		&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{family}},
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: off, Len: size},
		&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: size, Mask: mask, Xor: make([]byte, size)},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: p.Addr().AsSlice()},
	}
}

func prefixOf(s string) netip.Prefix {
	if p, err := netip.ParsePrefix(s); err == nil {
		return p
	}
	a := netip.MustParseAddr(s)
	return netip.PrefixFrom(a, a.BitLen())
}

func accept(parts ...[]expr.Any) []expr.Any {
	var out []expr.Any
	for _, p := range parts {
		out = append(out, p...)
	}
	return append(out, &expr.Verdict{Kind: expr.VerdictAccept})
}

// Rules returns the chains' rules (exposed for tests and review).
func (h HostFirewall) Rules() (input, output [][]expr.Any) {
	input = append(input, acceptEstablished(), acceptIface(expr.MetaKeyIIFNAME, "lo"),
		acceptProto(unix.IPPROTO_ICMP), acceptProto(unix.IPPROTO_ICMPV6))
	for _, p := range h.OpenTCP {
		input = append(input, accept(portMatch(unix.IPPROTO_TCP, p)))
	}
	for _, p := range h.OpenUDP {
		input = append(input, accept(portMatch(unix.IPPROTO_UDP, p)))
	}
	ports := make([]uint16, 0, len(h.AdminTCP))
	for p := range h.AdminTCP {
		ports = append(ports, p)
	}
	slices.Sort(ports)
	for _, p := range ports {
		for _, c := range h.AdminTCP[p] {
			input = append(input, accept(addrMatch(prefixOf(c), true), portMatch(unix.IPPROTO_TCP, p)))
		}
	}
	if h.EgressRestrict {
		output = append(output, acceptEstablished(), acceptIface(expr.MetaKeyOIFNAME, "lo"))
		for _, r := range h.Resolvers {
			output = append(output, accept(addrMatch(prefixOf(r), false), portMatch(unix.IPPROTO_UDP, 53)),
				accept(addrMatch(prefixOf(r), false), portMatch(unix.IPPROTO_TCP, 53)))
		}
		for _, d := range h.EgressAllow {
			output = append(output, accept(addrMatch(prefixOf(d), false)))
		}
	}
	return input, output
}

// Apply replaces the ghost_apicu table atomically (one netlink batch).
// Needs CAP_NET_ADMIN: run by the agent's privileged helper only.
func (h HostFirewall) Apply() error {
	if err := h.Check(); err != nil {
		return err
	}
	c, err := nftables.New()
	if err != nil {
		return err
	}
	t := &nftables.Table{Family: nftables.TableFamilyINet, Name: nftTable}
	c.AddTable(t)
	c.DelTable(t) // start from empty, in the same batch
	t = c.AddTable(t)
	drop := nftables.ChainPolicyDrop
	accept := nftables.ChainPolicyAccept
	in := c.AddChain(&nftables.Chain{Name: "input", Table: t, Type: nftables.ChainTypeFilter, Hooknum: nftables.ChainHookInput, Priority: nftables.ChainPriorityFilter, Policy: &drop})
	outPolicy := &accept
	if h.EgressRestrict {
		outPolicy = &drop
	}
	out := c.AddChain(&nftables.Chain{Name: "output", Table: t, Type: nftables.ChainTypeFilter, Hooknum: nftables.ChainHookOutput, Priority: nftables.ChainPriorityFilter, Policy: outPolicy})
	ri, ro := h.Rules()
	for _, e := range ri {
		c.AddRule(&nftables.Rule{Table: t, Chain: in, Exprs: e})
	}
	for _, e := range ro {
		c.AddRule(&nftables.Rule{Table: t, Chain: out, Exprs: e})
	}
	return c.Flush()
}

// Remove deletes the ghost_apicu table (back to the server's own rules).
func RemoveHostFirewall() error {
	c, err := nftables.New()
	if err != nil {
		return err
	}
	c.DelTable(&nftables.Table{Family: nftables.TableFamilyINet, Name: nftTable})
	return c.Flush()
}
