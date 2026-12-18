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
	"strings"
)

// Fortigate blocks addresses through the FortiOS REST API (cmdb): one
// address object per blocked address (named "ghost-<address>"), member of a
// dedicated address group (firewall/addrgrp, or addrgrp6 for IPv6) used by
// the client's deny policy. Authentication: a REST API administrator's token
// (Authorization: Bearer), whose profile allows "Firewall > Address"
// read-write only.
//
// FortiOS refuses an empty group: the client creates the group with one
// placeholder member of their own, which GHOST never touches.
type Fortigate struct {
	api   *apiClient
	group string
	vdom  string
}

// NewFortigate builds the driver (token from the environment; vdom
// optional, default root).
func NewFortigate(c APIConfig, token, vdom string) (*Fortigate, error) {
	if len(token) < 20 || strings.ContainsAny(token, " \t\r\n") {
		return nil, fmt.Errorf("enforce: fortigate: invalid API token")
	}
	if vdom != "" && !listNameRE.MatchString(vdom) {
		return nil, fmt.Errorf("enforce: fortigate: invalid vdom")
	}
	api, err := newAPIClient("fortigate", c, func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+token) })
	if err != nil {
		return nil, err
	}
	return &Fortigate{api: api, group: c.List, vdom: vdom}, nil
}

func (*Fortigate) Name() string { return "fortigate" }

func (f *Fortigate) q() string {
	if f.vdom == "" {
		return ""
	}
	return "?" + url.Values{"vdom": {f.vdom}}.Encode()
}

func fgObject(a netip.Addr) string {
	return "ghost-" + strings.ReplaceAll(a.String(), ":", "-")
}

func fgKinds(a netip.Addr) (addr, grp string) {
	if a.Is6() {
		return "firewall/address6", "firewall/addrgrp6"
	}
	return "firewall/address", "firewall/addrgrp"
}

type fgAnswer struct {
	Status  string `json:"status"`
	Results []struct {
		Name   string `json:"name"`
		Member []struct {
			Name string `json:"name"`
		} `json:"member"`
	} `json:"results"`
}

// members lists the group's members.
func (f *Fortigate) members(ctx context.Context, a netip.Addr) (map[string]bool, error) {
	_, grp := fgKinds(a)
	var out fgAnswer
	st, err := f.api.do(ctx, http.MethodGet, "/api/v2/cmdb/"+grp+"/"+url.PathEscape(f.group)+f.q(), nil, &out)
	if err != nil {
		return nil, err
	}
	if st == http.StatusNotFound || (st/100 == 2 && len(out.Results) == 0) {
		return nil, fmt.Errorf("fortigate: the address group %q does not exist: create it (with a placeholder member) and the policy that denies it", f.group)
	}
	if st/100 != 2 {
		return nil, fmt.Errorf("fortigate: reading the group failed (status %d)", st)
	}
	m := map[string]bool{}
	for _, x := range out.Results[0].Member {
		m[x.Name] = true
	}
	return m, nil
}

// Holds implements Verifier.
func (f *Fortigate) Holds(ctx context.Context, a netip.Addr) (bool, error) {
	m, err := f.members(ctx, a)
	return m[fgObject(a)], err
}

// Block creates the address object (if needed) and adds it to the group,
// then reads the group back.
func (f *Fortigate) Block(ctx context.Context, p netip.Prefix, note string) (string, error) {
	a, err := singleAddress(p)
	if err != nil {
		return "", err
	}
	m, err := f.members(ctx, a)
	if err != nil {
		return "", err
	}
	name := fgObject(a)
	if !m[name] {
		kind, grp := fgKinds(a)
		obj := map[string]string{"name": name, "comment": truncateNote(note)}
		if a.Is6() {
			obj["ip6"] = a.String() + "/128"
		} else {
			obj["subnet"] = a.String() + " 255.255.255.255"
		}
		st, err := f.api.do(ctx, http.MethodPost, "/api/v2/cmdb/"+kind+f.q(), obj, nil)
		if err != nil {
			return "", err
		}
		// 424 or 500 with "entry already exists": a leftover object of a
		// previous run, reused.
		if st/100 != 2 && st != http.StatusInternalServerError && st != http.StatusFailedDependency {
			return "", fmt.Errorf("fortigate refused the address object (status %d)", st)
		}
		st, err = f.api.do(ctx, http.MethodPost, "/api/v2/cmdb/"+grp+"/"+url.PathEscape(f.group)+"/member"+f.q(), map[string]string{"name": name}, nil)
		if err != nil {
			return "", err
		}
		if st/100 != 2 {
			return "", fmt.Errorf("fortigate refused the group membership (status %d)", st)
		}
	}
	if err := confirm(ctx, f, a, true); err != nil {
		return "", fmt.Errorf("fortigate: %w", err)
	}
	return a.String(), nil
}

// Unblock removes the object from the group and deletes it, then reads the
// group back.
func (f *Fortigate) Unblock(ctx context.Context, ref string) error {
	a, err := refAddr(ref)
	if err != nil {
		return err
	}
	m, err := f.members(ctx, a)
	if err != nil {
		return err
	}
	name := fgObject(a)
	kind, grp := fgKinds(a)
	if m[name] {
		st, err := f.api.do(ctx, http.MethodDelete, "/api/v2/cmdb/"+grp+"/"+url.PathEscape(f.group)+"/member/"+url.PathEscape(name)+f.q(), nil, nil)
		if err != nil {
			return err
		}
		if st/100 != 2 && st != http.StatusNotFound {
			return fmt.Errorf("fortigate refused to remove the member (status %d)", st)
		}
	}
	// The object itself: deleted once out of the group (404: already gone).
	st, err := f.api.do(ctx, http.MethodDelete, "/api/v2/cmdb/"+kind+"/"+url.PathEscape(name)+f.q(), nil, nil)
	if err != nil {
		return err
	}
	if st/100 != 2 && st != http.StatusNotFound {
		return fmt.Errorf("fortigate refused to delete the address object (status %d)", st)
	}
	if err := confirm(ctx, f, a, false); err != nil {
		return fmt.Errorf("fortigate: %w", err)
	}
	return nil
}

func truncateNote(s string) string {
	if len(s) > 255 {
		return s[:255]
	}
	return s
}
