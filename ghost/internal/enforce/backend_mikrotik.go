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
	"regexp"
)

// MikroTik blocks addresses in a dedicated address list of RouterOS v7, by
// its REST API (/rest/ip/firewall/address-list, /rest/ipv6/...). The client
// writes once the filter rule that drops src-address-list=<list>. The API
// user needs the "api" and "rest-api" policies, read and write.
type MikroTik struct {
	api  *apiClient
	list string
}

// NewMikroTik builds the driver (user and password from the environment).
func NewMikroTik(c APIConfig, user, password string) (*MikroTik, error) {
	if user == "" || password == "" {
		return nil, fmt.Errorf("enforce: mikrotik: user and password are required")
	}
	api, err := newAPIClient("mikrotik", c, func(r *http.Request) { r.SetBasicAuth(user, password) })
	if err != nil {
		return nil, err
	}
	return &MikroTik{api: api, list: c.List}, nil
}

func (*MikroTik) Name() string { return "mikrotik" }

type mtEntry struct {
	ID      string `json:".id"`
	Address string `json:"address"`
	List    string `json:"list"`
}

var mtIDRE = regexp.MustCompile(`^\*[0-9A-Fa-f]{1,16}$`)

func mtPath(a netip.Addr) string {
	if a.Is6() {
		return "/rest/ipv6/firewall/address-list"
	}
	return "/rest/ip/firewall/address-list"
}

// mtAddr is how RouterOS writes the address: IPv6 entries carry a prefix.
func mtAddr(a netip.Addr) string {
	if a.Is6() {
		return a.String() + "/128"
	}
	return a.String()
}

// entries lists the dedicated list's entries for a.
func (m *MikroTik) entries(ctx context.Context, a netip.Addr) ([]mtEntry, error) {
	var out []mtEntry
	q := url.Values{"list": {m.list}, "address": {mtAddr(a)}}
	st, err := m.api.do(ctx, http.MethodGet, mtPath(a)+"?"+q.Encode(), nil, &out)
	if err != nil {
		return nil, err
	}
	if st/100 != 2 {
		return nil, fmt.Errorf("mikrotik: reading the address list failed (status %d)", st)
	}
	var mine []mtEntry
	for _, e := range out {
		if e.List == m.list && (e.Address == mtAddr(a) || e.Address == a.String()) {
			mine = append(mine, e)
		}
	}
	return mine, nil
}

// Holds implements Verifier.
func (m *MikroTik) Holds(ctx context.Context, a netip.Addr) (bool, error) {
	e, err := m.entries(ctx, a)
	return len(e) > 0, err
}

// Block adds the address to the list (once), then reads it back.
func (m *MikroTik) Block(ctx context.Context, p netip.Prefix, note string) (string, error) {
	a, err := singleAddress(p)
	if err != nil {
		return "", err
	}
	have, err := m.entries(ctx, a)
	if err != nil {
		return "", err
	}
	if len(have) == 0 {
		var created mtEntry
		st, err := m.api.do(ctx, http.MethodPut, mtPath(a), map[string]string{"list": m.list, "address": mtAddr(a), "comment": note}, &created)
		if err != nil {
			return "", err
		}
		if st/100 != 2 {
			return "", fmt.Errorf("mikrotik refused the entry (status %d)", st)
		}
	}
	if err := confirm(ctx, m, a, true); err != nil {
		return "", fmt.Errorf("mikrotik: %w", err)
	}
	return a.String(), nil
}

// Unblock removes the address's entries from the list, then reads it back.
func (m *MikroTik) Unblock(ctx context.Context, ref string) error {
	a, err := refAddr(ref)
	if err != nil {
		return err
	}
	have, err := m.entries(ctx, a)
	if err != nil {
		return err
	}
	for _, e := range have {
		if !mtIDRE.MatchString(e.ID) {
			return fmt.Errorf("mikrotik: unexpected entry id")
		}
		// The id goes in the path as RouterOS writes it ("*1"): RouterOS
		// refuses the escaped form "%2A1" (found against a real CHR 7.16).
		// It is checked by mtIDRE above, so it holds nothing else.
		st, err := m.api.do(ctx, http.MethodDelete, mtPath(a)+"/"+e.ID, nil, nil)
		if err != nil {
			return err
		}
		if st/100 != 2 && st != http.StatusNotFound {
			return fmt.Errorf("mikrotik refused the deletion (status %d)", st)
		}
	}
	if err := confirm(ctx, m, a, false); err != nil {
		return fmt.Errorf("mikrotik: %w", err)
	}
	return nil
}
