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
)

// OPNsense blocks addresses in a dedicated alias, through the official API
// (/api/firewall/alias_util/add|delete|list/<alias>, HTTP Basic with an API
// key and secret). The client creates once the alias (type "External
// (advanced)", or "Host(s)") and the rule that blocks it; GHOST only adds
// and removes entries, which take effect at once in the packet filter.
type OPNsense struct {
	api   *apiClient
	alias string
}

// NewOPNsense builds the driver (API key and secret from the environment).
func NewOPNsense(c APIConfig, key, secret string) (*OPNsense, error) {
	if key == "" || secret == "" {
		return nil, fmt.Errorf("enforce: opnsense: API key and secret are required")
	}
	api, err := newAPIClient("opnsense", c, func(r *http.Request) { r.SetBasicAuth(key, secret) })
	if err != nil {
		return nil, err
	}
	return &OPNsense{api: api, alias: c.List}, nil
}

func (*OPNsense) Name() string { return "opnsense" }

// Check verifies that the dedicated alias exists (a missing alias is the
// most common setup error: GHOST does not create it).
func (o *OPNsense) Check(ctx context.Context) error {
	var out struct {
		UUID string `json:"uuid"`
	}
	st, err := o.api.do(ctx, http.MethodGet, "/api/firewall/alias/getAliasUUID/"+url.PathEscape(o.alias), nil, &out)
	if err != nil {
		return err
	}
	if st/100 != 2 || out.UUID == "" {
		return fmt.Errorf("opnsense: the alias %q does not exist: create it (type External or Host) and the rule that blocks it", o.alias)
	}
	return nil
}

// Holds implements Verifier.
func (o *OPNsense) Holds(ctx context.Context, a netip.Addr) (bool, error) {
	var out struct {
		Rows []struct {
			IP string `json:"ip"`
		} `json:"rows"`
	}
	st, err := o.api.do(ctx, http.MethodGet, "/api/firewall/alias_util/list/"+url.PathEscape(o.alias), nil, &out)
	if err != nil {
		return false, err
	}
	if st == http.StatusNotFound {
		return false, fmt.Errorf("opnsense: the alias %q does not exist", o.alias)
	}
	if st/100 != 2 {
		return false, fmt.Errorf("opnsense: reading the alias failed (status %d)", st)
	}
	for _, r := range out.Rows {
		if x, err := netip.ParsePrefix(r.IP); err == nil && x.IsSingleIP() && x.Addr().Unmap() == a {
			return true, nil
		}
		if x, err := netip.ParseAddr(r.IP); err == nil && x.Unmap() == a {
			return true, nil
		}
	}
	return false, nil
}

func (o *OPNsense) change(ctx context.Context, op string, a netip.Addr) error {
	var out struct {
		Status string `json:"status"`
	}
	st, err := o.api.do(ctx, http.MethodPost, "/api/firewall/alias_util/"+op+"/"+url.PathEscape(o.alias), map[string]string{"address": a.String()}, &out)
	if err != nil {
		return err
	}
	if st == http.StatusNotFound {
		return fmt.Errorf("opnsense: the alias %q does not exist", o.alias)
	}
	if st/100 != 2 || (out.Status != "done" && out.Status != "") {
		return fmt.Errorf("opnsense refused %s (status %d, %q)", op, st, out.Status)
	}
	return nil
}

// Block adds the address to the alias (once), then reads it back.
func (o *OPNsense) Block(ctx context.Context, p netip.Prefix, _ string) (string, error) {
	a, err := singleAddress(p)
	if err != nil {
		return "", err
	}
	held, err := o.Holds(ctx, a)
	if err != nil {
		return "", err
	}
	if !held {
		if err := o.change(ctx, "add", a); err != nil {
			return "", err
		}
	}
	if err := confirm(ctx, o, a, true); err != nil {
		return "", fmt.Errorf("opnsense: %w", err)
	}
	return a.String(), nil
}

// Unblock removes the address from the alias, then reads it back.
func (o *OPNsense) Unblock(ctx context.Context, ref string) error {
	a, err := refAddr(ref)
	if err != nil {
		return err
	}
	held, err := o.Holds(ctx, a)
	if err != nil {
		return err
	}
	if held {
		if err := o.change(ctx, "delete", a); err != nil {
			return err
		}
	}
	if err := confirm(ctx, o, a, false); err != nil {
		return fmt.Errorf("opnsense: %w", err)
	}
	return nil
}
