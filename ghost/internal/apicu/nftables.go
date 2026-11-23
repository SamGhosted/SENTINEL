package apicu

import (
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"
)

// HostFirewall is the kernel side of layers 1 (inbound) and 7 (outbound):
// the protected server's own packet filter, in its own nftables table
// ("ghost_apicu"), written through netlink by the integrated library (no
// external nft program).
type HostFirewall struct {
	// Inbound: ports open to everyone, and ports open only to some ranges
	// (administration: SSH from the office, the GHOST SaaS…).
	OpenTCP  []uint16            `json:"open_tcp"`
	OpenUDP  []uint16            `json:"open_udp"`
	AdminTCP map[uint16][]string `json:"admin_tcp"` // port -> CIDRs
	// Outbound: when EgressRestrict is set, the server may only reach these
	// ranges (plus DNS to Resolvers): a compromised server cannot call home.
	EgressRestrict bool     `json:"egress_restrict"`
	EgressAllow    []string `json:"egress_allow"`
	Resolvers      []string `json:"resolvers"`
}

const nftTable = "ghost_apicu"

// Check validates the plan before anything is applied.
func (h HostFirewall) Check() error {
	for p, cidrs := range h.AdminTCP {
		if p == 0 || len(cidrs) == 0 {
			return fmt.Errorf("apicu: admin port %d without ranges", p)
		}
		for _, c := range cidrs {
			if _, err := netip.ParsePrefix(c); err != nil {
				return fmt.Errorf("apicu: %q is not a range", c)
			}
		}
	}
	for _, c := range append(append([]string{}, h.EgressAllow...), h.Resolvers...) {
		if _, err := netip.ParsePrefix(c); err != nil {
			if _, err2 := netip.ParseAddr(c); err2 != nil {
				return fmt.Errorf("apicu: %q is not an address or range", c)
			}
		}
	}
	if h.EgressRestrict && len(h.Resolvers) == 0 {
		return errors.New("apicu: a restricted egress needs at least one DNS resolver")
	}
	if len(h.OpenTCP)+len(h.OpenUDP)+len(h.AdminTCP) == 0 {
		return errors.New("apicu: no inbound port at all would cut the server off")
	}
	return nil
}

// Render describes the ruleset in plain words, for review before applying.
func (h HostFirewall) Render() string {
	var b strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&b, f+"\n", a...) }
	w("table inet %s", nftTable)
	w("  entrée : refus par défaut ; acceptés : connexions établies, boucle locale, ICMP")
	for _, p := range h.OpenTCP {
		w("  entrée : TCP %d ouvert à tous", p)
	}
	for _, p := range h.OpenUDP {
		w("  entrée : UDP %d ouvert à tous", p)
	}
	ports := make([]int, 0, len(h.AdminTCP))
	for p := range h.AdminTCP {
		ports = append(ports, int(p))
	}
	sort.Ints(ports)
	for _, p := range ports {
		w("  entrée : TCP %d réservé à %s", p, strings.Join(h.AdminTCP[uint16(p)], ", "))
	}
	if h.EgressRestrict {
		w("  sortie : refus par défaut ; acceptés : connexions établies, boucle locale, DNS vers %s, destinations %s",
			strings.Join(h.Resolvers, ", "), strings.Join(h.EgressAllow, ", "))
	} else {
		w("  sortie : non restreinte")
	}
	return b.String()
}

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
	ports := make([]int, 0, len(h.AdminTCP))
	for p := range h.AdminTCP {
		ports = append(ports, int(p))
	}
	sort.Ints(ports)
	for _, p := range ports {
		for _, c := range h.AdminTCP[uint16(p)] {
			input = append(input, accept(addrMatch(prefixOf(c), true), portMatch(unix.IPPROTO_TCP, uint16(p))))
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

// Pending is a ruleset applied on trial: it is removed automatically unless
// Confirm is called in time (the agent confirms only once it can still
// reach the SaaS through the new rules). A bad policy can never lock the
// server out for good.
type Pending struct {
	mu         sync.Mutex
	timer      *time.Timer
	confirmed  bool
	RolledBack chan struct{}
}

// ApplyWithRollback applies h and arms the rollback after d.
func ApplyWithRollback(h HostFirewall, d time.Duration, apply func(HostFirewall) error, remove func() error) (*Pending, error) {
	if err := apply(h); err != nil {
		return nil, err
	}
	p := &Pending{RolledBack: make(chan struct{})}
	p.timer = time.AfterFunc(d, func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		if !p.confirmed {
			_ = remove()
			close(p.RolledBack)
		}
	})
	return p, nil
}

// Confirm keeps the ruleset.
func (p *Pending) Confirm() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	select {
	case <-p.RolledBack:
		return false
	default:
	}
	p.confirmed = true
	p.timer.Stop()
	return true
}
