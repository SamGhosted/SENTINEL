// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package apicu

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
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
	ports := make([]uint16, 0, len(h.AdminTCP))
	for p := range h.AdminTCP {
		ports = append(ports, p)
	}
	slices.Sort(ports)
	for _, p := range ports {
		w("  entrée : TCP %d réservé à %s", p, strings.Join(h.AdminTCP[p], ", "))
	}
	if h.EgressRestrict {
		w("  sortie : refus par défaut ; acceptés : connexions établies, boucle locale, DNS vers %s, destinations %s",
			strings.Join(h.Resolvers, ", "), strings.Join(h.EgressAllow, ", "))
	} else {
		w("  sortie : non restreinte")
	}
	return b.String()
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
