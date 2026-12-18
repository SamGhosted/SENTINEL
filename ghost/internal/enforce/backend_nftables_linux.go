// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//go:build linux

package enforce

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sync"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"
)

// NFTables blocks addresses in the kernel firewall of the machine the
// bridge runs on (roadmap C3), in GHOST's own table: two interval sets
// (IPv4, IPv6) and a drop rule in the input and forward hooks. The
// client's own tables and rules are never read nor touched. Every block
// and every lift is checked afterwards by reading the set back from the
// kernel: an order is confirmed only when the kernel holds what was asked.
// Needs CAP_NET_ADMIN.
type NFTables struct {
	Table string // default "ghost_enforce"
	mu    sync.Mutex
	conn  func() (*nftables.Conn, error)
}

const defaultNFTable = "ghost_enforce"

func set4(t *nftables.Table) *nftables.Set {
	return &nftables.Set{Table: t, Name: "blocked4", KeyType: nftables.TypeIPAddr, Interval: true}
}

func set6(t *nftables.Table) *nftables.Set {
	return &nftables.Set{Table: t, Name: "blocked6", KeyType: nftables.TypeIP6Addr, Interval: true}
}

// NewNFTables prepares GHOST's table, keeping the blocks already in it
// (they belong to orders in force, which the bridge's state file tracks).
func NewNFTables(table string) (*NFTables, error) {
	if table == "" {
		table = defaultNFTable
	}
	n := &NFTables{Table: table, conn: func() (*nftables.Conn, error) { return nftables.New() }}
	if err := n.ensure(); err != nil {
		return nil, fmt.Errorf("enforce: nftables: %w", err)
	}
	return n, nil
}

func (*NFTables) Name() string { return "nftables" }

func (n *NFTables) table() *nftables.Table {
	return &nftables.Table{Family: nftables.TableFamilyINet, Name: n.Table}
}

// ensure creates the table, sets and drop rules when they are missing.
// An existing, complete table is left as it is (its elements are orders in
// force); an incomplete one is rebuilt.
func (n *NFTables) ensure() error {
	c, err := n.conn()
	if err != nil {
		return err
	}
	t := n.table()
	if ok, err := n.complete(c, t); err != nil {
		return err
	} else if ok {
		return nil
	}
	c.AddTable(t)
	c.DelTable(t) // start from empty, in the same batch
	t = c.AddTable(t)
	s4, s6 := set4(t), set6(t)
	if err := c.AddSet(s4, nil); err != nil {
		return err
	}
	if err := c.AddSet(s6, nil); err != nil {
		return err
	}
	accept := nftables.ChainPolicyAccept
	prio := nftables.ChainPriorityRef(*nftables.ChainPriorityFilter - 10)
	for _, hook := range []struct {
		name string
		h    *nftables.ChainHook
	}{{"input", nftables.ChainHookInput}, {"forward", nftables.ChainHookForward}} {
		ch := c.AddChain(&nftables.Chain{Name: hook.name, Table: t, Type: nftables.ChainTypeFilter, Hooknum: hook.h, Priority: prio, Policy: &accept})
		c.AddRule(&nftables.Rule{Table: t, Chain: ch, Exprs: dropFrom(s4, unix.NFPROTO_IPV4, 12, 4)})
		c.AddRule(&nftables.Rule{Table: t, Chain: ch, Exprs: dropFrom(s6, unix.NFPROTO_IPV6, 8, 16)})
	}
	return c.Flush()
}

// dropFrom drops packets whose source address is in the set.
func dropFrom(s *nftables.Set, family byte, off, size uint32) []expr.Any {
	return []expr.Any{
		&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{family}},
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: off, Len: size},
		&expr.Lookup{SourceRegister: 1, SetName: s.Name, SetID: s.ID},
		&expr.Verdict{Kind: expr.VerdictDrop},
	}
}

func (n *NFTables) complete(c *nftables.Conn, t *nftables.Table) (bool, error) {
	tables, err := c.ListTablesOfFamily(nftables.TableFamilyINet)
	if err != nil {
		return false, err
	}
	found := false
	for _, x := range tables {
		found = found || x.Name == t.Name
	}
	if !found {
		return false, nil
	}
	for _, name := range []string{"blocked4", "blocked6"} {
		if _, err := c.GetSetByName(t, name); err != nil {
			return false, nil
		}
	}
	chains, err := c.ListChainsOfTableFamily(nftables.TableFamilyINet)
	if err != nil {
		return false, err
	}
	n2 := 0
	for _, ch := range chains {
		if ch.Table.Name == t.Name && (ch.Name == "input" || ch.Name == "forward") {
			rules, err := c.GetRules(t, ch)
			if err != nil || len(rules) != 2 {
				return false, nil
			}
			n2++
		}
	}
	return n2 == 2, nil
}

func elements(p netip.Prefix) (*nftables.Set, []nftables.SetElement, error) { //nolint:unparam // set chosen by setFor
	p = p.Masked()
	start := p.Addr()
	end := lastOf(p).Next()
	els := []nftables.SetElement{{Key: start.AsSlice()}}
	if end.IsValid() {
		els = append(els, nftables.SetElement{Key: end.AsSlice(), IntervalEnd: true})
	} else {
		return nil, nil, errors.New("enforce: the last range of the address space cannot be blocked")
	}
	return nil, els, nil
}

func lastOf(p netip.Prefix) netip.Addr {
	b := p.Masked().Addr().AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 0x80 >> (i % 8)
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

func (n *NFTables) setFor(p netip.Prefix) *nftables.Set {
	if p.Addr().Is4() {
		return set4(n.table())
	}
	return set6(n.table())
}

// Holds reports whether the kernel set holds exactly the range of p.
func (n *NFTables) Holds(p netip.Prefix) (bool, error) {
	c, err := n.conn()
	if err != nil {
		return false, err
	}
	s, err := c.GetSetByName(n.table(), n.setFor(p).Name)
	if err != nil {
		return false, err
	}
	els, err := c.GetSetElements(s)
	if err != nil {
		return false, err
	}
	p = p.Masked()
	wantStart, wantEnd := p.Addr(), lastOf(p).Next()
	var start, end bool
	for _, e := range els {
		a, ok := netip.AddrFromSlice(e.Key)
		if !ok {
			continue
		}
		a = a.Unmap()
		start = start || !e.IntervalEnd && a == wantStart
		end = end || e.IntervalEnd && a == wantEnd
	}
	return start && end, nil
}

// Block adds the range, then confirms it in the kernel.
func (n *NFTables) Block(_ context.Context, p netip.Prefix, _ string) (string, error) {
	p = p.Masked()
	n.mu.Lock()
	defer n.mu.Unlock()
	if ok, err := n.Holds(p); err == nil && ok {
		return p.String(), nil // idempotent: already blocked
	}
	c, err := n.conn()
	if err != nil {
		return "", err
	}
	s, err := c.GetSetByName(n.table(), n.setFor(p).Name)
	if err != nil {
		return "", fmt.Errorf("enforce: GHOST's nftables table is missing: %w", err)
	}
	_, els, err := elements(p)
	if err != nil {
		return "", err
	}
	if err := c.SetAddElements(s, els); err != nil {
		return "", err
	}
	if err := c.Flush(); err != nil {
		return "", fmt.Errorf("enforce: nftables refused the block: %w", err)
	}
	ok, err := n.Holds(p)
	if err != nil || !ok {
		return "", fmt.Errorf("enforce: block of %s not confirmed in the kernel (%v)", p, err)
	}
	return p.String(), nil
}

// Unblock removes the range, then confirms it is gone.
func (n *NFTables) Unblock(_ context.Context, ref string) error {
	p, err := netip.ParsePrefix(ref)
	if err != nil {
		return fmt.Errorf("enforce: reference %q", ref)
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	ok, err := n.Holds(p)
	if err != nil {
		return err
	}
	if !ok {
		return nil // already gone
	}
	c, err := n.conn()
	if err != nil {
		return err
	}
	s, err := c.GetSetByName(n.table(), n.setFor(p).Name)
	if err != nil {
		return err
	}
	_, els, _ := elements(p)
	if err := c.SetDeleteElements(s, els); err != nil {
		return err
	}
	if err := c.Flush(); err != nil {
		return fmt.Errorf("enforce: nftables refused the lift: %w", err)
	}
	if ok, err := n.Holds(p); err != nil || ok {
		return fmt.Errorf("enforce: lift of %s not confirmed in the kernel (%v)", p, err)
	}
	return nil
}

// Remove deletes GHOST's table (uninstall).
func (n *NFTables) Remove() error {
	c, err := n.conn()
	if err != nil {
		return err
	}
	c.DelTable(n.table())
	return c.Flush()
}
