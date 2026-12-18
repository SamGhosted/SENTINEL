// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package netinv

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/SamGhosted/SENTINEL/ghost/internal/egress"
)

// MaxField bounds any value copied from a target into the evidence.
const MaxField = 120

// expand turns the token's addresses (single addresses or prefixes) into a
// sorted, de-duplicated list, bounded by max (an inventory targets known
// hosts, not a wide sweep). It mirrors internal/engines/sshaudit.
func expand(tokenAddrs []string, max int, name string) ([]netip.Addr, error) {
	if max <= 0 {
		return nil, fmt.Errorf("%s: no address allowed", name)
	}
	seen := map[netip.Addr]bool{}
	for _, a := range tokenAddrs {
		if p, err := netip.ParsePrefix(a); err == nil {
			p, err = normalize(p, name)
			if err != nil {
				return nil, err
			}
			host := p.Addr().BitLen() - p.Bits()
			if host > 20 || uint64(1)<<host > uint64(max)+2 {
				return nil, fmt.Errorf("%s: range %s is larger than %d addresses; split the request", name, p, max)
			}
			short := (p.Addr().Is4() && p.Bits() < 31) || (p.Addr().Is6() && p.Bits() < 127)
			for ip := p.Addr(); ip.IsValid() && p.Contains(ip); ip = ip.Next() {
				if short && (ip == p.Addr() || (p.Addr().Is4() && !p.Contains(ip.Next()))) {
					continue
				}
				seen[ip] = true
				if len(seen) > max {
					return nil, fmt.Errorf("%s: more than %d addresses; split the request", name, max)
				}
			}
			continue
		}
		ip, err := netip.ParseAddr(a)
		if err != nil || ip.Zone() != "" {
			return nil, fmt.Errorf("%s: unparsable token address %q", name, a)
		}
		seen[ip.Unmap()] = true
	}
	if len(seen) == 0 {
		return nil, fmt.Errorf("%s: the token holds no address", name)
	}
	if len(seen) > max {
		return nil, fmt.Errorf("%s: more than %d addresses; split the request", name, max)
	}
	out := make([]netip.Addr, 0, len(seen))
	for ip := range seen {
		out = append(out, ip)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Less(out[j]) })
	return out, nil
}

func normalize(p netip.Prefix, name string) (netip.Prefix, error) {
	p = p.Masked()
	if p.Addr().Zone() != "" {
		return netip.Prefix{}, fmt.Errorf("%s: scoped range %s", name, p)
	}
	if !p.Addr().Is4In6() {
		return p, nil
	}
	if p.Bits() < 96 {
		return netip.Prefix{}, fmt.Errorf("%s: range %s mixes IPv4-mapped and IPv6 addresses", name, p)
	}
	return netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96).Masked(), nil
}

func portList(tokenPorts []int, name string) ([]int, error) {
	if len(tokenPorts) == 0 {
		return nil, fmt.Errorf("%s: the token allows no port", name)
	}
	out := make([]int, 0, len(tokenPorts))
	for _, p := range tokenPorts {
		if p < 1 || p > 65535 {
			return nil, fmt.Errorf("%s: invalid port %d in the token", name, p)
		}
		out = append(out, p)
	}
	sort.Ints(out)
	return slices.Compact(out), nil
}

// paceInterval is the spacing of connection attempts at rate, a little more
// than 1/rate so the egress controller's own limit never stops the run.
func paceInterval(rate int) time.Duration {
	rate = min(max(rate, 1), hardMaxRate)
	return time.Second * 11 / time.Duration(rate*10)
}

// pacer spaces connection attempts evenly: there is no burst.
func pacer(rate int) func(context.Context) error {
	interval := paceInterval(rate)
	var (
		mu   sync.Mutex
		next time.Time
	)
	return func(ctx context.Context) error {
		mu.Lock()
		now := time.Now()
		at := next
		if at.Before(now) {
			at = now
		}
		next = at.Add(interval)
		mu.Unlock()
		if wait := time.Until(at); wait > 0 {
			t := time.NewTimer(wait)
			defer t.Stop()
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-t.C:
			}
		}
		return ctx.Err()
	}
}

// Fatal reports whether err must stop the whole execution (the egress
// controller refused or ended the session, the context ended, or the session
// cut a connection) as opposed to being an observation about one service.
func Fatal(ctx context.Context, err error) bool {
	return ctx.Err() != nil || errors.Is(err, egress.ErrDenied) || errors.Is(err, egress.ErrSessionEnded) ||
		errors.Is(err, egress.ErrRateExceeded) || errors.Is(err, egress.ErrTokenReused) ||
		errors.Is(err, egress.ErrTokenInvalid) || errors.Is(err, net.ErrClosed)
}

// OneLine bounds and sanitizes a value a target put in a banner: control
// characters are removed or become a space, the result is valid UTF-8, cut to
// MaxField bytes on a rune boundary.
func OneLine(s string) string {
	s = strings.Map(func(r rune) rune {
		switch {
		case r == '\r' || r == '\n' || r == '\t':
			return ' '
		case r < 0x20 || r == 0x7f:
			return -1
		default:
			return r
		}
	}, s)
	s = strings.ToValidUTF8(s, "")
	s = strings.TrimSpace(s)
	if len(s) <= MaxField {
		return s
	}
	cut := MaxField
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "…"
}
