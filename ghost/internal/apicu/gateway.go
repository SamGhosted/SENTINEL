package apicu

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"
)

// Gateway mode (evolution E6, docs/ghost/APICU-PASSERELLE.md): Apicu filters
// between two zones of the network (workstations and servers, say), in the
// kernel's forward hook, in its own nftables table. The plan is part of
// the signed policy; it is applied with an automatic rollback, and GHOST's
// own addresses are always let through so a rule can never cut GHOST off.

// Zone is a part of the network behind one interface.
type Zone struct {
	Name   string   `json:"name"`
	Iface  string   `json:"iface"`
	Ranges []string `json:"ranges"`
}

// Basis says what a rule rests on, shown with it in the console.
const (
	BasisStandard = "norme" // a recommendation (ANSSI cloisonnement, CIS)
	BasisLearned  = "comportement appris"
	BasisAdmin    = "décision de l'administrateur"
	BasisThreat   = "renseignement sur la menace"
)

// GatewayRule lets (or refuses) a flow from one zone to another.
type GatewayRule struct {
	ID      string   `json:"id"`
	From    string   `json:"from"`
	To      string   `json:"to"`
	Proto   string   `json:"proto"` // tcp, udp, icmp, any
	Ports   []uint16 `json:"ports,omitempty"`
	Sources []string `json:"sources,omitempty"` // only these addresses of the From zone
	Action  string   `json:"action"`            // accept, drop
	Basis   string   `json:"basis"`
	Explain string   `json:"explain"` // French
}

// Gateway is the plan.
type Gateway struct {
	Zones []Zone        `json:"zones"`
	Rules []GatewayRule `json:"rules"`
	// GHOST is GHOST's own addresses (the instance, its collectors): always
	// accepted, both ways, before any other rule.
	GHOST []string `json:"ghost"`
	// Reputation lists addresses and networks known as malicious (updated
	// out of band): dropped in both directions.
	Reputation []string `json:"reputation,omitempty"`
	// SSHPerMinute bounds new SSH connections across the gateway (0: no
	// bound); SSHAllow restricts who may open them.
	SSHPerMinute uint32   `json:"ssh_per_minute,omitempty"`
	SSHAllow     []string `json:"ssh_allow,omitempty"`
}

const nftGatewayTable = "ghost_apicu_gw"

var zoneRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,30}$`)

func parseAddrs(list []string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, s := range list {
		s = strings.TrimSpace(s)
		if p, err := netip.ParsePrefix(s); err == nil {
			out = append(out, p.Masked())
			continue
		}
		a, err := netip.ParseAddr(s)
		if err != nil {
			return nil, fmt.Errorf("apicu: %q is not an address or range", s)
		}
		out = append(out, netip.PrefixFrom(a, a.BitLen()))
	}
	return out, nil
}

// Check validates the plan before anything is applied.
func (g Gateway) Check() error {
	if len(g.Zones) < 2 {
		return errors.New("apicu: a gateway separates at least two zones")
	}
	if len(g.GHOST) == 0 {
		return errors.New("apicu: GHOST's addresses are required (they are never cut off)")
	}
	zones := map[string]bool{}
	ifaces := map[string]bool{}
	for _, z := range g.Zones {
		if !zoneRe.MatchString(z.Name) || z.Iface == "" || len(z.Iface) > 15 || zones[z.Name] || ifaces[z.Iface] {
			return fmt.Errorf("apicu: zone %q: name, unique interface (15 characters at most) required", z.Name)
		}
		zones[z.Name], ifaces[z.Iface] = true, true
		if _, err := parseAddrs(z.Ranges); err != nil {
			return err
		}
	}
	for _, list := range [][]string{g.GHOST, g.Reputation, g.SSHAllow} {
		if _, err := parseAddrs(list); err != nil {
			return err
		}
	}
	ids := map[string]bool{}
	for _, r := range g.Rules {
		if r.ID == "" || ids[r.ID] {
			return fmt.Errorf("apicu: rule %q: unique ID required", r.ID)
		}
		ids[r.ID] = true
		if !zones[r.From] || !zones[r.To] || r.From == r.To {
			return fmt.Errorf("apicu: rule %s: unknown or identical zones", r.ID)
		}
		switch r.Proto {
		case "tcp", "udp":
		case "icmp", "any":
			if len(r.Ports) > 0 {
				return fmt.Errorf("apicu: rule %s: ports only for tcp or udp", r.ID)
			}
		default:
			return fmt.Errorf("apicu: rule %s: protocol %q", r.ID, r.Proto)
		}
		if r.Action != "accept" && r.Action != "drop" {
			return fmt.Errorf("apicu: rule %s: action %q", r.ID, r.Action)
		}
		if r.Basis == "" || strings.TrimSpace(r.Explain) == "" {
			return fmt.Errorf("apicu: rule %s: every rule says what it rests on and why", r.ID)
		}
		if _, err := parseAddrs(r.Sources); err != nil {
			return err
		}
	}
	return nil
}

func (g Gateway) zone(name string) Zone {
	for _, z := range g.Zones {
		if z.Name == name {
			return z
		}
	}
	return Zone{}
}

// Render describes the plan in plain words, each rule with its basis.
func (g Gateway) Render() string {
	var b strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&b, f+"\n", a...) }
	w("passerelle Apicu (table inet %s, transit entre zones)", nftGatewayTable)
	for _, z := range g.Zones {
		w("  zone %s : interface %s, réseaux %s", z.Name, z.Iface, strings.Join(z.Ranges, ", "))
	}
	w("  toujours accepté : connexions établies ; GHOST (%s), dans les deux sens", strings.Join(g.GHOST, ", "))
	if len(g.Reputation) > 0 {
		w("  refusé : %d adresse(s) ou réseau(x) de mauvaise réputation", len(g.Reputation))
	}
	if g.SSHPerMinute > 0 || len(g.SSHAllow) > 0 {
		w("  SSH : %d nouvelles connexions par minute au plus ; autorisé depuis %s", g.SSHPerMinute, orAll(g.SSHAllow))
	}
	for _, r := range g.Rules {
		ports := "tous les ports"
		if len(r.Ports) > 0 {
			var ps []string
			for _, p := range r.Ports {
				ps = append(ps, fmt.Sprint(p))
			}
			ports = "ports " + strings.Join(ps, ",")
		}
		act := map[string]string{"accept": "autorisé", "drop": "refusé"}[r.Action]
		w("  [%s] %s → %s, %s %s : %s (%s) — %s", r.ID, r.From, r.To, r.Proto, ports, act, r.Basis, r.Explain)
	}
	w("  tout autre transit entre zones : refusé")
	return b.String()
}

func orAll(s []string) string {
	if len(s) == 0 {
		return "partout"
	}
	return strings.Join(s, ", ")
}

func ifaceMatch(key expr.MetaKey, name string) []expr.Any {
	return []expr.Any{&expr.Meta{Key: key, Register: 1}, &expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: ifname(name)}}
}

func protoMatch(proto byte) []expr.Any {
	return []expr.Any{&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1}, &expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{proto}}}
}

func verdict(k expr.VerdictKind) []expr.Any { return []expr.Any{&expr.Verdict{Kind: k}} }

func join(parts ...[]expr.Any) []expr.Any {
	var out []expr.Any
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

// newConn matches a connection's first packet (ct state new).
func newConn() []expr.Any {
	return []expr.Any{
		&expr.Ct{Register: 1, Key: expr.CtKeySTATE},
		&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 4, Mask: binaryutil.NativeEndian.PutUint32(expr.CtStateBitNEW), Xor: binaryutil.NativeEndian.PutUint32(0)},
		&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: binaryutil.NativeEndian.PutUint32(0)},
	}
}

// ForwardRules returns the forward chain (exposed for tests and review),
// in order: established, GHOST, reputation, SSH, the plan's rules.
func (g Gateway) ForwardRules() ([][]expr.Any, error) {
	if err := g.Check(); err != nil {
		return nil, err
	}
	var out [][]expr.Any
	out = append(out, acceptEstablished())
	ghost, _ := parseAddrs(g.GHOST)
	for _, p := range ghost {
		out = append(out, accept(addrMatch(p, true)), accept(addrMatch(p, false)))
	}
	if len(g.Reputation) > 0 {
		for _, fam := range []string{"4", "6"} {
			for _, src := range []bool{true, false} {
				out = append(out, join(repLookup(fam, src), verdict(expr.VerdictDrop)))
			}
		}
	}
	if len(g.SSHAllow) > 0 {
		allow, _ := parseAddrs(g.SSHAllow)
		for _, p := range allow {
			out = append(out, join(addrMatch(p, true), portMatch(unix.IPPROTO_TCP, 22), newConn(), sshLimit(g.SSHPerMinute), verdict(expr.VerdictAccept)))
		}
		out = append(out, join(portMatch(unix.IPPROTO_TCP, 22), verdict(expr.VerdictDrop)))
	} else if g.SSHPerMinute > 0 {
		// Over the bound: dropped; under it, the plan's rules decide.
		out = append(out, join(portMatch(unix.IPPROTO_TCP, 22), newConn(), []expr.Any{&expr.Limit{Type: expr.LimitTypePkts, Rate: uint64(g.SSHPerMinute), Unit: expr.LimitTimeMinute, Over: true, Burst: g.SSHPerMinute}}, verdict(expr.VerdictDrop)))
	}
	for _, r := range g.Rules {
		from, to := g.zone(r.From), g.zone(r.To)
		srcs, _ := parseAddrs(r.Sources)
		if len(srcs) == 0 {
			srcs = []netip.Prefix{{}}
		}
		for _, s := range srcs {
			base := join(ifaceMatch(expr.MetaKeyIIFNAME, from.Iface), ifaceMatch(expr.MetaKeyOIFNAME, to.Iface))
			if s.IsValid() {
				base = join(base, addrMatch(s, true))
			}
			v := expr.VerdictAccept
			if r.Action == "drop" {
				v = expr.VerdictDrop
			}
			switch {
			case r.Proto == "any":
				out = append(out, join(base, verdict(v)))
			case r.Proto == "icmp":
				out = append(out, join(base, protoMatch(unix.IPPROTO_ICMP), verdict(v)), join(base, protoMatch(unix.IPPROTO_ICMPV6), verdict(v)))
			case len(r.Ports) == 0:
				p := byte(unix.IPPROTO_TCP)
				if r.Proto == "udp" {
					p = unix.IPPROTO_UDP
				}
				out = append(out, join(base, protoMatch(p), verdict(v)))
			default:
				p := byte(unix.IPPROTO_TCP)
				if r.Proto == "udp" {
					p = unix.IPPROTO_UDP
				}
				for _, port := range r.Ports {
					out = append(out, join(base, portMatch(p, port), verdict(v)))
				}
			}
		}
	}
	return out, nil
}

func sshLimit(perMinute uint32) []expr.Any {
	if perMinute == 0 {
		return nil
	}
	return []expr.Any{&expr.Limit{Type: expr.LimitTypePkts, Rate: uint64(perMinute), Unit: expr.LimitTimeMinute, Burst: perMinute}}
}

func repSetName(fam string) string { return "reputation" + fam }

// repLookup matches the source (or destination) address in the reputation set.
func repLookup(fam string, src bool) []expr.Any {
	var family byte = unix.NFPROTO_IPV4
	off, size := uint32(16), uint32(4)
	if src {
		off = 12
	}
	if fam == "6" {
		family, size, off = unix.NFPROTO_IPV6, 16, 24
		if src {
			off = 8
		}
	}
	return []expr.Any{
		&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{family}},
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: off, Len: size},
		&expr.Lookup{SourceRegister: 1, SetName: repSetName(fam)},
	}
}

// repElements are the interval elements of a reputation set.
func repElements(list []string, v6 bool) []nftables.SetElement {
	ps, _ := parseAddrs(list)
	var out []nftables.SetElement
	for _, p := range ps {
		if p.Addr().Is6() != v6 || p.Addr().Is4In6() {
			continue
		}
		start := p.Masked().Addr()
		end := lastAddr(p).Next()
		out = append(out, nftables.SetElement{Key: start.AsSlice()})
		if end.IsValid() {
			out = append(out, nftables.SetElement{Key: end.AsSlice(), IntervalEnd: true})
		}
	}
	return out
}

func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Masked().Addr().AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 0x80 >> (i % 8)
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

// Apply replaces the gateway table atomically (one netlink batch). Needs
// CAP_NET_ADMIN on the gateway machine.
func (g Gateway) Apply() error {
	rules, err := g.ForwardRules()
	if err != nil {
		return err
	}
	c, err := nftables.New()
	if err != nil {
		return err
	}
	t := &nftables.Table{Family: nftables.TableFamilyINet, Name: nftGatewayTable}
	c.AddTable(t)
	c.DelTable(t)
	t = c.AddTable(t)
	drop := nftables.ChainPolicyDrop
	fw := c.AddChain(&nftables.Chain{Name: "forward", Table: t, Type: nftables.ChainTypeFilter, Hooknum: nftables.ChainHookForward, Priority: nftables.ChainPriorityFilter, Policy: &drop})
	if len(g.Reputation) > 0 {
		for _, fam := range []string{"4", "6"} {
			kt := nftables.TypeIPAddr
			if fam == "6" {
				kt = nftables.TypeIP6Addr
			}
			s := &nftables.Set{Table: t, Name: repSetName(fam), KeyType: kt, Interval: true}
			if err := c.AddSet(s, repElements(g.Reputation, fam == "6")); err != nil {
				return err
			}
		}
	}
	for _, e := range rules {
		c.AddRule(&nftables.Rule{Table: t, Chain: fw, Exprs: e})
	}
	return c.Flush()
}

// RemoveGateway deletes the gateway table (forwarding back to the
// machine's own rules).
func RemoveGateway() error {
	c, err := nftables.New()
	if err != nil {
		return err
	}
	c.DelTable(&nftables.Table{Family: nftables.TableFamilyINet, Name: nftGatewayTable})
	return c.Flush()
}

// ApplyGatewayWithRollback applies g on trial, like the host firewall:
// removed after d unless confirmed.
func ApplyGatewayWithRollback(g Gateway, d time.Duration, apply func(Gateway) error, remove func() error) (*Pending, error) {
	if err := apply(g); err != nil {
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

// SortRules keeps the plan's rules in a stable order (drops first, then
// by zones), for review.
func SortRules(rs []GatewayRule) {
	sort.SliceStable(rs, func(i, j int) bool {
		if rs[i].Action != rs[j].Action {
			return rs[i].Action == "drop"
		}
		return rs[i].From+rs[i].To < rs[j].From+rs[j].To
	})
}
