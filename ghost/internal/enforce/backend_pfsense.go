// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package enforce

import (
	"context"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"sync"
)

// PfSense blocks addresses in a dedicated alias through the REST API of the
// pfSense-pkg-RESTAPI package (v2: GET /api/v2/firewall/aliases?name=,
// PATCH /api/v2/firewall/alias, POST /api/v2/firewall/apply; header
// X-API-Key). pfSense has no REST API of its own: the package is the one
// the pfSense community documents for automation. The client creates once
// the alias (type "host") and the rule that blocks it.
//
// The alias's address list is replaced as a whole (read, change, write,
// apply, read back): writes are serialised in the bridge; a change made on
// the device by someone else between GHOST's read and write would be
// overwritten, which is why the alias must be GHOST's alone.
type PfSense struct {
	api   *apiClient
	alias string
	mu    sync.Mutex
}

// NewPfSense builds the driver (API key from the environment).
func NewPfSense(c APIConfig, key string) (*PfSense, error) {
	if key == "" {
		return nil, fmt.Errorf("enforce: pfsense: API key is required")
	}
	api, err := newAPIClient("pfsense", c, func(r *http.Request) { r.Header.Set("X-API-Key", key) })
	if err != nil {
		return nil, err
	}
	return &PfSense{api: api, alias: c.List}, nil
}

func (*PfSense) Name() string { return "pfsense" }

type pfAlias struct {
	ID      int      `json:"id"`
	Name    string   `json:"name"`
	Type    string   `json:"type"`
	Address []string `json:"address"`
	Detail  []string `json:"detail"`
}

func (p *PfSense) read(ctx context.Context) (pfAlias, error) {
	var out struct {
		Data []pfAlias `json:"data"`
	}
	st, err := p.api.do(ctx, http.MethodGet, "/api/v2/firewall/aliases?"+url.Values{"name": {p.alias}}.Encode(), nil, &out)
	if err != nil {
		return pfAlias{}, err
	}
	if st/100 != 2 {
		return pfAlias{}, fmt.Errorf("pfsense: reading the aliases failed (status %d)", st)
	}
	for _, a := range out.Data {
		if a.Name == p.alias {
			if a.Type != "host" {
				return pfAlias{}, fmt.Errorf("pfsense: the alias %q must be of type host (it is %q)", p.alias, a.Type)
			}
			return a, nil
		}
	}
	return pfAlias{}, fmt.Errorf("pfsense: the alias %q does not exist: create it (type host) and the rule that blocks it", p.alias)
}

func pfHas(al pfAlias, a netip.Addr) int {
	for i, s := range al.Address {
		if x, err := netip.ParseAddr(s); err == nil && x.Unmap() == a {
			return i
		}
	}
	return -1
}

// Holds implements Verifier.
func (p *PfSense) Holds(ctx context.Context, a netip.Addr) (bool, error) {
	al, err := p.read(ctx)
	if err != nil {
		return false, err
	}
	return pfHas(al, a) >= 0, nil
}

func (p *PfSense) write(ctx context.Context, al pfAlias) error {
	if al.Detail == nil || len(al.Detail) != len(al.Address) {
		al.Detail = make([]string, len(al.Address))
		for i := range al.Detail {
			al.Detail[i] = "GHOST"
		}
	}
	st, err := p.api.do(ctx, http.MethodPatch, "/api/v2/firewall/alias", map[string]any{"id": al.ID, "address": al.Address, "detail": al.Detail}, nil)
	if err != nil {
		return err
	}
	if st/100 != 2 {
		return fmt.Errorf("pfsense refused the alias update (status %d)", st)
	}
	st, err = p.api.do(ctx, http.MethodPost, "/api/v2/firewall/apply", map[string]any{}, nil)
	if err != nil {
		return err
	}
	if st/100 != 2 {
		return fmt.Errorf("pfsense refused to apply the change (status %d)", st)
	}
	return nil
}

// Block adds the address to the alias (once), applies, then reads it back.
func (p *PfSense) Block(ctx context.Context, pr netip.Prefix, _ string) (string, error) {
	a, err := singleAddress(pr)
	if err != nil {
		return "", err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	al, err := p.read(ctx)
	if err != nil {
		return "", err
	}
	if pfHas(al, a) < 0 {
		al.Address = append(al.Address, a.String())
		if al.Detail != nil && len(al.Detail) == len(al.Address)-1 {
			al.Detail = append(al.Detail, "GHOST")
		}
		if err := p.write(ctx, al); err != nil {
			return "", err
		}
	}
	if err := confirm(ctx, p, a, true); err != nil {
		return "", fmt.Errorf("pfsense: %w", err)
	}
	return a.String(), nil
}

// Unblock removes the address from the alias, applies, then reads it back.
func (p *PfSense) Unblock(ctx context.Context, ref string) error {
	a, err := refAddr(ref)
	if err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	al, err := p.read(ctx)
	if err != nil {
		return err
	}
	if i := pfHas(al, a); i >= 0 {
		al.Address = append(al.Address[:i], al.Address[i+1:]...)
		if al.Detail != nil && i < len(al.Detail) {
			al.Detail = append(al.Detail[:i], al.Detail[i+1:]...)
		}
		if err := p.write(ctx, al); err != nil {
			return err
		}
	}
	if err := confirm(ctx, p, a, false); err != nil {
		return fmt.Errorf("pfsense: %w", err)
	}
	return nil
}
