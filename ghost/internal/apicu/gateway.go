// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package apicu

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"time"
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
