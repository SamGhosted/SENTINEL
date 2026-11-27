package collect

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/inventory"
	"github.com/SamGhosted/SENTINEL/ghost/internal/vault"
)

// Target is a host to collect from, with the vault credential to use.
type Target struct {
	Host         string // IP or name
	CredentialID string // vault entry id
}

// Plan builds the collection targets from the vault: every host in the
// inventory whose address falls inside the scope (a CIDR) of an SSH
// credential gets that credential. A host with no matching credential is
// skipped (nothing is guessed).
func Plan(v *vault.Vault, inv *inventory.Inventory) []Target {
	type scoped struct {
		id    string
		cidrs []netip.Prefix
	}
	var creds []scoped
	for _, e := range v.List() {
		if e.Kind != vault.KindSSH {
			continue
		}
		var cs []netip.Prefix
		for _, s := range e.Scope {
			if p, err := netip.ParsePrefix(s); err == nil {
				cs = append(cs, p)
			}
		}
		creds = append(creds, scoped{e.ID, cs})
	}
	var out []Target
	seen := map[string]bool{}
	for _, d := range inv.List() {
		for _, a := range d.Addresses {
			ip, err := netip.ParseAddr(a)
			if err != nil {
				continue
			}
			for _, c := range creds {
				for _, p := range c.cidrs {
					if p.Contains(ip) && !seen[a] {
						out = append(out, Target{Host: a, CredentialID: c.id})
						seen[a] = true
					}
				}
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Host < out[j].Host })
	return out
}

// Scheduler runs collection against targets on a period and feeds a
// persisted inventory. Everything it does is read-only configuration
// collection through the vault credentials the administrator confided.
type Scheduler struct {
	Vault    *vault.Vault
	Known    *KnownHosts
	Script   []byte // collect-linux.sh
	InvPath  string // where the inventory is persisted
	Period   time.Duration
	Dial     func(ctx context.Context, network, addr string) (net.Conn, error) // optional (tests)
	OnResult func(host string, deviceID string, err error)
}

// RunOnce collects from every planned target once and saves the inventory.
func (s *Scheduler) RunOnce(ctx context.Context) error {
	inv, err := inventory.Load(s.InvPath)
	if err != nil {
		return err
	}
	for _, t := range Plan(s.Vault, inv) {
		cred, err := s.Vault.Get(t.CredentialID)
		if err != nil {
			s.report(t.Host, "", err)
			continue
		}
		runner := SSHRunner{Cred: *cred.Secret, HostKey: s.Known.Callback(), Dial: s.Dial}
		res, err := LinuxCollector{Runner: runner, Script: s.Script}.Collect(ctx, t.Host, inv)
		s.report(t.Host, res.DeviceID, err)
	}
	return inv.Save(s.InvPath)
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
