// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package addrslice restricts an execution to a slice of its token's
// addresses (roadmap B46). A sweep over a large declared range keeps the
// range as its target, so the decision point checks the declared asset
// exactly, and gives each batch an address_slice parameter: the engine then
// probes only the slice. A slice must lie inside the token's addresses; it
// can only narrow what was authorised, never widen it.
package addrslice

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

// Param is the request parameter naming the slice (comma-separated
// addresses or ranges).
const Param = "address_slice"

// Apply returns the token addresses narrowed to slice ("" leaves them as
// they are). Every element of the slice must be inside one token address
// or range, or the execution is refused.
func Apply(tokenAddrs []string, slice string) ([]string, error) {
	slice = strings.TrimSpace(slice)
	if slice == "" {
		return tokenAddrs, nil
	}
	var allowed []netip.Prefix
	for _, a := range tokenAddrs {
		p, err := toPrefix(a)
		if err != nil {
			return nil, fmt.Errorf("address_slice: token address %q: %w", a, err)
		}
		allowed = append(allowed, p)
	}
	var out []string
	for _, s := range strings.Split(slice, ",") {
		p, err := toPrefix(strings.TrimSpace(s))
		if err != nil {
			return nil, fmt.Errorf("address_slice: %w", err)
		}
		inside := false
		for _, a := range allowed {
			if a.Bits() <= p.Bits() && a.Contains(p.Addr()) {
				inside = true
				break
			}
		}
		if !inside {
			return nil, fmt.Errorf("address_slice: %s is outside the addresses the token allows", p)
		}
		out = append(out, p.String())
	}
	if len(out) == 0 {
		return nil, errors.New("address_slice: empty")
	}
	return out, nil
}

func toPrefix(s string) (netip.Prefix, error) {
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Masked(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("invalid address or range %q", s)
	}
	return netip.PrefixFrom(a, a.BitLen()), nil
}
