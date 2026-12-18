// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package surface watches what the client exposes on the Internet
// (evolution E13), only for the domains and public addresses the client
// has proven it owns (the ownership proofs of the decision point):
//
//   - subdomains, from the Certificate Transparency logs and the DNS;
//   - exposed services, compared from one mandated evaluation (ghostd
//     assess, level L2) to the next: "a new port appeared on your public
//     address";
//   - look-alike domains (domaincheck variants) that start resolving;
//   - e-mail addresses of the domain listed in public breaches, through a
//     legitimate service (Have I Been Pwned for verified domains): only
//     the address, the breach and its date, never a password.
//
// Everything new is an alert (sent through E9 by the caller). The state is
// a JSON file written atomically; every source is behind an interface, so
// the tests run without a network.
package surface

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/netmap"
)

// Owned is a proven asset of the client.
type Owned struct {
	Domains []string       // registrable domains (example.com)
	Ranges  []netip.Prefix // public addresses or ranges
}

// SubdomainSource lists names under a domain (CT logs, passive DNS).
type SubdomainSource interface {
	Name() string
	Subdomains(ctx context.Context, domain string) ([]string, error)
}

// Resolver resolves a name (nil error and no address: does not exist).
type Resolver interface {
	LookupHost(ctx context.Context, host string) ([]string, error)
}

// Breach is one listing of an address in a public breach.
type Breach struct {
	Email string    `json:"email"`
	Name  string    `json:"breach"`
	Date  time.Time `json:"date"` // when the breach happened
}

// LeakSource lists the addresses of a domain found in breaches.
type LeakSource interface {
	Breaches(ctx context.Context, domain string) ([]Breach, error)
}

// Alert is one change of the surface.
type Alert struct {
	Kind     string    `json:"kind"` // subdomain-new, port-new, port-gone, lookalike-registered, leak-new
	Severity string    `json:"severity"`
	Asset    string    `json:"asset"` // domain or address concerned
	Detail   string    `json:"detail"`
	Advice   string    `json:"advice"`
	At       time.Time `json:"at"`
}

// State is what the watch remembers.
type State struct {
	Subdomains map[string]time.Time `json:"subdomains"` // name -> first seen
	Ports      map[string][]int     `json:"ports"`      // address -> open ports (last complete map)
	Lookalikes map[string]time.Time `json:"lookalikes"` // resolving variant -> first seen
	Leaks      map[string]time.Time `json:"leaks"`      // email|breach -> first seen
	Primed     map[string]bool      `json:"primed"`     // domain or address: first round done (no alert for the existing)
}

// Bounds.
const (
	MaxSubdomains = 20_000
	MaxLeaks      = 50_000
	MaxVariants   = 200
)

// Config configures a Watch.
type Config struct {
	StatePath  string
	Subdomains []SubdomainSource
	Resolver   Resolver
	Leaks      LeakSource // nil: no breach check (no API key)
	Variants   func(domain string) []string
}

// Watch keeps the state of the surface.
type Watch struct {
	mu  sync.Mutex
	cfg Config
	st  State
}

// Open reads the state.
func Open(cfg Config) (*Watch, error) {
	if cfg.StatePath == "" {
		return nil, errors.New("surface: a state file is required")
	}
	w := &Watch{cfg: cfg, st: State{Subdomains: map[string]time.Time{}, Ports: map[string][]int{}, Lookalikes: map[string]time.Time{},
		Leaks: map[string]time.Time{}, Primed: map[string]bool{}}}
	raw, err := os.ReadFile(cfg.StatePath) // #nosec G304 -- the instance's own state file
	if err == nil {
		if err := json.Unmarshal(raw, &w.st); err != nil {
			return nil, errors.New("surface: damaged state")
		}
		for _, m := range []*map[string]time.Time{&w.st.Subdomains, &w.st.Lookalikes, &w.st.Leaks} {
			if *m == nil {
				*m = map[string]time.Time{}
			}
		}
		if w.st.Ports == nil {
			w.st.Ports = map[string][]int{}
		}
		if w.st.Primed == nil {
			w.st.Primed = map[string]bool{}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	return w, nil
}

func (w *Watch) save() error {
	b, _ := json.Marshal(w.st)
	if err := os.MkdirAll(filepath.Dir(w.cfg.StatePath), 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(w.cfg.StatePath), ".surface-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() { _ = os.Remove(tmp) }()
	if _, err := f.Write(b); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, w.cfg.StatePath)
}

// under reports whether name is domain or one of its subdomains.
func under(name, domain string) bool {
	return name == domain || strings.HasSuffix(name, "."+domain)
}

func clean(name string) string {
	name = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
	name = strings.TrimPrefix(name, "*.")
	if len(name) > 253 || strings.ContainsAny(name, " /\\@:") {
		return ""
	}
	return name
}

// Round checks the domains (subdomains, look-alikes, breaches) of the owned
// assets and returns what is new. The first round of a domain only learns
// what exists. A source that fails is reported in the error; the others
// still run.
func (w *Watch) Round(ctx context.Context, owned Owned, now time.Time) ([]Alert, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	var out []Alert
	var errs []error
	for _, d := range owned.Domains {
		d = clean(d)
		if d == "" {
			continue
		}
		primed := w.st.Primed[d]
		// Subdomains.
		for _, src := range w.cfg.Subdomains {
			names, err := src.Subdomains(ctx, d)
			if err != nil {
				errs = append(errs, fmt.Errorf("surface: %s: %w", src.Name(), err))
				continue
			}
			for _, n := range names {
				n = clean(n)
				if n == "" || !under(n, d) {
					continue // never outside the proven domain
				}
				if _, ok := w.st.Subdomains[n]; ok || len(w.st.Subdomains) >= MaxSubdomains {
					continue
				}
				w.st.Subdomains[n] = now.UTC()
				if primed {
					detail := "nouveau nom publié : " + n + " (source : " + src.Name() + ")"
					if w.cfg.Resolver != nil {
						if addrs, err := w.cfg.Resolver.LookupHost(ctx, n); err == nil && len(addrs) > 0 {
							detail += ", résout vers " + strings.Join(addrs[:min(len(addrs), 4)], ", ")
						}
					}
					out = append(out, Alert{Kind: "subdomain-new", Severity: "medium", Asset: d, Detail: detail, At: now.UTC(),
						Advice: "Vérifier que ce service est connu et voulu ; sinon le retirer, ou demander une évaluation sous mandat de ce nouveau point d'entrée."})
				}
			}
		}
		// Look-alike domains that started resolving.
		if w.cfg.Variants != nil && w.cfg.Resolver != nil {
			vs := w.cfg.Variants(d)
			if len(vs) > MaxVariants {
				vs = vs[:MaxVariants]
			}
			for _, v := range vs {
				if _, ok := w.st.Lookalikes[v]; ok {
					continue
				}
				addrs, err := w.cfg.Resolver.LookupHost(ctx, v)
				if err != nil || len(addrs) == 0 {
					continue
				}
				w.st.Lookalikes[v] = now.UTC()
				if primed {
					out = append(out, Alert{Kind: "lookalike-registered", Severity: "high", Asset: d, Detail: "le domaine ressemblant " + v + " est désormais actif", At: now.UTC(),
						Advice: "Prévenir les équipes et les clients d'un risque d'hameçonnage ; demander le retrait au bureau d'enregistrement si le domaine imite votre marque."})
				}
			}
		}
		// Breaches.
		if w.cfg.Leaks != nil {
			bs, err := w.cfg.Leaks.Breaches(ctx, d)
			if err != nil {
				errs = append(errs, fmt.Errorf("surface: breaches: %w", err))
			} else {
				for _, b := range bs {
					e := strings.ToLower(b.Email)
					if !strings.HasSuffix(e, "@"+d) {
						continue // only the proven domain's addresses
					}
					k := e + "|" + b.Name
					if _, ok := w.st.Leaks[k]; ok || len(w.st.Leaks) >= MaxLeaks {
						continue
					}
					w.st.Leaks[k] = now.UTC()
					if primed {
						when := ""
						if !b.Date.IsZero() {
							when = " (fuite du " + b.Date.Format("2006-01-02") + ")"
						}
						out = append(out, Alert{Kind: "leak-new", Severity: "high", Asset: d, Detail: "l'adresse " + e + " figure dans la fuite publique « " + b.Name + " »" + when, At: now.UTC(),
							Advice: "Changer le mot de passe de ce compte et de tout compte qui le réutilise, et activer la double authentification."})
					}
				}
			}
		}
		w.st.Primed[d] = true
	}
	return out, errors.Join(append(errs, w.save())...)
}

// ObserveMap compares a mandated mapping run (ghostd assess) with the last
// one for the owned public addresses: a new open port is an alert; a port
// gone is reported only from a complete run (an incomplete one proves
// nothing).
func (w *Watch) ObserveMap(m netmap.Map, owned Owned, now time.Time) ([]Alert, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	var out []Alert
	seen := map[string]bool{}
	for _, dev := range m.Devices {
		a, err := netip.ParseAddr(dev.Address)
		if err != nil || !ownedAddr(a.Unmap(), owned) || !a.IsGlobalUnicast() || a.IsPrivate() {
			continue
		}
		addr := a.Unmap().String()
		seen[addr] = true
		var ports []int
		for _, s := range dev.Services {
			if s.Port > 0 && s.Port < 65536 {
				ports = append(ports, s.Port)
			}
		}
		sort.Ints(ports)
		old := map[int]bool{}
		for _, p := range w.st.Ports[addr] {
			old[p] = true
		}
		primed := w.st.Primed[addr]
		svc := map[int]string{}
		for _, s := range dev.Services {
			svc[s.Port] = s.Service
		}
		for _, p := range ports {
			if !old[p] && primed {
				out = append(out, Alert{Kind: "port-new", Severity: "high", Asset: addr, At: now.UTC(),
					Detail: fmt.Sprintf("un nouveau port est apparu sur votre adresse publique %s : %d (%s)", addr, p, orUnknown(svc[p])),
					Advice: "Vérifier que ce service doit être joignable depuis Internet ; sinon le fermer au pare-feu. Une évaluation sous mandat précisera sa version et ses faiblesses."})
			}
		}
		if m.Complete {
			open := map[int]bool{}
			for _, p := range ports {
				open[p] = true
			}
			for p := range old {
				if !open[p] && primed {
					out = append(out, Alert{Kind: "port-gone", Severity: "info", Asset: addr, At: now.UTC(),
						Detail: fmt.Sprintf("le port %d n'est plus joignable sur %s", p, addr), Advice: "Rien à faire si la fermeture est voulue."})
				}
			}
			w.st.Ports[addr] = ports
		} else {
			// Incomplete: only add what was seen.
			merged := append([]int(nil), w.st.Ports[addr]...)
			for _, p := range ports {
				if !old[p] {
					merged = append(merged, p)
				}
			}
			sort.Ints(merged)
			w.st.Ports[addr] = merged
		}
		w.st.Primed[addr] = true
	}
	return out, w.save()
}

func orUnknown(s string) string {
	if s == "" {
		return "service non identifié"
	}
	return s
}

func ownedAddr(a netip.Addr, o Owned) bool {
	for _, p := range o.Ranges {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// Summary is the current surface.
type Summary struct {
	Subdomains []string         `json:"subdomains"`
	Ports      map[string][]int `json:"ports"`
	Lookalikes []string         `json:"lookalikes"`
	Leaks      int              `json:"leaked_accounts"`
}

// Summary returns the current state (sorted).
func (w *Watch) Summary() Summary {
	w.mu.Lock()
	defer w.mu.Unlock()
	s := Summary{Ports: map[string][]int{}, Subdomains: []string{}, Lookalikes: []string{}}
	for n := range w.st.Subdomains {
		s.Subdomains = append(s.Subdomains, n)
	}
	for n := range w.st.Lookalikes {
		s.Lookalikes = append(s.Lookalikes, n)
	}
	for a, p := range w.st.Ports {
		s.Ports[a] = p
	}
	emails := map[string]bool{}
	for k := range w.st.Leaks {
		emails[strings.SplitN(k, "|", 2)[0]] = true
	}
	s.Leaks = len(emails)
	sort.Strings(s.Subdomains)
	sort.Strings(s.Lookalikes)
	return s
}
