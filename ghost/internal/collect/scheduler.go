// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package collect

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/inventory"
	"github.com/SamGhosted/SENTINEL/ghost/internal/vault"
)

// Target is a host to collect from, with the vault credential to use.
type Target struct {
	Host         string // IP or name
	CredentialID string // vault entry id
	Kind         string // vault kind: ssh, winrm, snmpv3 or hypervisor
	// Fallbacks are the other credentials whose scope also covers the
	// host, tried in order only when the machine refuses the previous one
	// (wrong account or password), each journaled before its connection.
	Fallbacks []Target
}

// AuthRefused reports whether a collection error is the machine refusing
// the account (so another confided access may be tried).
func AuthRefused(err error) bool {
	if err == nil {
		return false
	}
	m := err.Error()
	return strings.Contains(m, "unable to authenticate") || strings.Contains(m, "no supported methods remain") ||
		strings.Contains(m, "401") || strings.Contains(m, "authentication")
}

// collectable are the credential kinds the scheduler knows how to use.
var collectable = map[string]bool{vault.KindSSH: true, vault.KindWinRM: true, vault.KindSNMPv3: true, vault.KindHypervisor: true}

// Plan builds the collection targets from the vault: every host in the
// inventory whose address falls inside the scope (a CIDR) of a credential
// (SSH, WinRM, SNMPv3 or hypervisor) gets that credential; the first
// matching credential wins (vault order, by label). A host with no matching
// credential is skipped (nothing is guessed).
func Plan(v *vault.Vault, inv *inventory.Inventory) []Target {
	type scoped struct {
		id    string
		kind  string
		cidrs []netip.Prefix
	}
	var creds []scoped
	for _, e := range v.List() {
		if !collectable[e.Kind] {
			continue
		}
		var cs []netip.Prefix
		for _, s := range e.Scope {
			if p, err := netip.ParsePrefix(s); err == nil {
				cs = append(cs, p)
			}
		}
		creds = append(creds, scoped{e.ID, e.Kind, cs})
	}
	var out []Target
	seen := map[string]int{}
	for _, d := range inv.List() {
		for _, a := range d.Addresses {
			ip, err := netip.ParseAddr(a)
			if err != nil {
				continue
			}
			for _, c := range creds {
				for _, p := range c.cidrs {
					if !p.Contains(ip) {
						continue
					}
					i, ok := seen[a]
					switch {
					case !ok:
						seen[a] = len(out)
						out = append(out, Target{Host: a, CredentialID: c.id, Kind: c.kind})
					case out[i].CredentialID != c.id && !hasFallback(out[i], c.id):
						out[i].Fallbacks = append(out[i].Fallbacks, Target{Host: a, CredentialID: c.id, Kind: c.kind})
					}
					break
				}
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Host < out[j].Host })
	return out
}

func hasFallback(t Target, id string) bool {
	for _, f := range t.Fallbacks {
		if f.CredentialID == id {
			return true
		}
	}
	return false
}

// Scheduler runs collection against targets on a period and feeds a
// persisted inventory. Everything it does is read-only configuration
// collection through the vault credentials the administrator confided.
type Scheduler struct {
	Vault  *vault.Vault
	Known  *KnownHosts
	Script []byte // collect-linux.sh
	// WindowsScript is collect-windows.ps1 (WinRM targets); without it,
	// WinRM targets are reported as not collected.
	WindowsScript []byte
	InvPath       string // where the inventory is persisted
	Period        time.Duration
	Dial          func(ctx context.Context, network, addr string) (net.Conn, error) // optional (tests)
	OnResult      func(host string, deviceID string, err error)
	// BeforeEach, when set, runs before a target is contacted (the journal
	// entry); an error skips that target: nothing unjournaled is collected.
	BeforeEach func(Target) error
	// OnExport, when set, receives each raw collector export (SSH, WinRM),
	// so the caller can keep it for the configuration and package reviews.
	OnExport func(host string, export []byte)
	// OnPlan, when set, receives the planned targets before any contact.
	OnPlan func([]Target)
	// OnRefused, when set, is told each access the machine refused before
	// the next one is tried.
	OnRefused func(Target, error)
}

// RunOnce collects from every planned target once and saves the inventory.
func (s *Scheduler) RunOnce(ctx context.Context) error {
	inv, err := inventory.Load(s.InvPath)
	if err != nil {
		return err
	}
	plan := Plan(s.Vault, inv)
	if s.OnPlan != nil {
		s.OnPlan(plan)
	}
	for _, first := range plan {
		var dev string
		var err error
		for _, t := range append([]Target{first}, first.Fallbacks...) {
			if s.BeforeEach != nil {
				if jerr := s.BeforeEach(t); jerr != nil {
					err = fmt.Errorf("journal unavailable, not collected: %w", jerr)
					break
				}
			}
			cred, gerr := s.Vault.Get(t.CredentialID)
			if gerr != nil {
				err = gerr
				continue
			}
			dev, err = s.one(ctx, t, *cred.Secret, inv)
			if !AuthRefused(err) {
				break
			}
			if s.OnRefused != nil {
				s.OnRefused(t, err)
			}
		}
		s.report(first.Host, dev, err)
	}
	return inv.Save(s.InvPath)
}

// one collects one target with the method its credential's kind calls for.
func (s *Scheduler) one(ctx context.Context, t Target, sec vault.Secret, inv *inventory.Inventory) (string, error) {
	switch t.Kind {
	case vault.KindSSH:
		res, err := LinuxCollector{Runner: SSHRunner{Cred: sec, HostKey: s.Known.Callback(), Dial: s.Dial}, Script: s.Script}.Collect(ctx, t.Host, inv)
		s.export(t.Host, res, err)
		return res.DeviceID, err
	case vault.KindWinRM:
		if len(s.WindowsScript) == 0 {
			return "", errors.New("collect: no Windows collector script configured")
		}
		r := WinRMRunner{Cred: sec, CACert: []byte(sec.CACert)}
		if s.Dial != nil {
			r.Dial = func(n, a string) (net.Conn, error) { return s.Dial(ctx, n, a) }
		}
		res, err := LinuxCollector{Runner: r, Script: s.WindowsScript}.Collect(ctx, t.Host, inv)
		s.export(t.Host, res, err)
		return res.DeviceID, err
	case vault.KindSNMPv3:
		o, err := SNMPCollector{Cred: sec, Dial: s.Dial}.Collect(ctx, t.Host, nil)
		if err != nil {
			return "", err
		}
		return inv.Apply(o), nil
	case vault.KindHypervisor:
		obs, err := HypervisorCollector{Platform: sec.Platform, Cred: sec, CACert: []byte(sec.CACert), Dial: s.Dial}.Collect(ctx, t.Host, inv)
		return fmt.Sprintf("%d machines", len(obs)), err
	}
	return "", fmt.Errorf("collect: no method for credential kind %q", t.Kind)
}

func (s *Scheduler) export(host string, res Result, err error) {
	if err == nil && s.OnExport != nil && len(res.Export) > 0 {
		s.OnExport(host, res.Export)
	}
}

func (s *Scheduler) report(host, dev string, err error) {
	if s.OnResult != nil {
		s.OnResult(host, dev, err)
	}
}

// Run collects on each tick until the context ends.
func (s *Scheduler) Run(ctx context.Context) error {
	if s.Period <= 0 {
		s.Period = time.Hour
	}
	if err := s.RunOnce(ctx); err != nil {
		return err
	}
	t := time.NewTicker(s.Period)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
			if err := s.RunOnce(ctx); err != nil {
				return fmt.Errorf("collect cycle: %w", err)
			}
		}
	}
}
