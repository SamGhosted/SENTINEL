// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package policy

import (
	"errors"
	"net/netip"
	"strings"
	"unicode/utf8"
)

// Identifier normalization (§4.2 step 3). Every identifier the decision point
// compares (request targets, asset identifiers, exclusions) goes through
// NormalizeTarget, so two spellings of one asset are never treated as two
// assets, and an identifier without a single unambiguous reading is refused
// rather than guessed at.

const (
	maxIdentifierLen = 2048
	maxHostnameLen   = 253
	maxLabelLen      = 63
	maxSubjectLen    = 256
)

var errInvalidIdentifier = errors.New("policy: invalid identifier")

// NormalizeTarget returns the canonical form of an asset identifier:
//   - IP address: netip canonical text, IPv4-mapped IPv6 unmapped, no zone;
//   - CIDR: canonical text, IPv4-mapped unmapped; host bits must be zero;
//   - hostname: lower case, one trailing dot removed, LDH labels, the last
//     label starting with a letter (so "0x7f.1" or "1.2.3" never pass as a
//     name that a resolver could read as an address);
//   - anything else (cloud account, repository URL…): lower case.
//
// Only printable ASCII is accepted: an internationalised name must be given
// in its A-label (punycode) form, since the standard library has no IDNA
// mapping and two Unicode spellings of one name must not diverge.
func NormalizeTarget(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" || len(s) > maxIdentifierLen {
		return "", errInvalidIdentifier
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e {
			return "", errInvalidIdentifier
		}
	}
	if strings.Contains(s, "/") {
		if p, err := netip.ParsePrefix(s); err == nil {
			p, ok := canonicalPrefix(p)
			if !ok {
				return "", errInvalidIdentifier
			}
			return p.String(), nil
		}
	}
	if a, err := netip.ParseAddr(s); err == nil {
		if a.Zone() != "" {
			return "", errInvalidIdentifier
		}
		return a.Unmap().String(), nil
	}
	lower := strings.ToLower(s)
	if strings.Contains(lower, ".") && strings.Trim(lower, "abcdefghijklmnopqrstuvwxyz0123456789.-_") == "" {
		return normalizeHostname(lower)
	}
	if strings.ContainsAny(lower, "%[]") {
		// Bracketed or zoned addresses have no single reading.
		return "", errInvalidIdentifier
	}
	return lower, nil
}

// canonicalPrefix unmaps an IPv4-mapped prefix and refuses one with host bits
// set ("192.0.2.5/24" could mean the host or the whole range).
func canonicalPrefix(p netip.Prefix) (netip.Prefix, bool) {
	a := p.Addr()
	if a.Zone() != "" {
		return netip.Prefix{}, false
	}
	if a.Is4In6() {
		if p.Bits() < 96 {
			return netip.Prefix{}, false
		}
		p = netip.PrefixFrom(a.Unmap(), p.Bits()-96)
	}
	if p != p.Masked() {
		return netip.Prefix{}, false
	}
	return p, true
}

func normalizeHostname(s string) (string, error) {
	s = strings.TrimSuffix(s, ".")
	if s == "" || len(s) > maxHostnameLen {
		return "", errInvalidIdentifier
	}
	labels := strings.Split(s, ".")
	for _, l := range labels {
		if l == "" || len(l) > maxLabelLen || l[0] == '-' || l[len(l)-1] == '-' {
			return "", errInvalidIdentifier
		}
	}
	if last := labels[len(labels)-1]; last[0] < 'a' || last[0] > 'z' {
		return "", errInvalidIdentifier
	}
	return s, nil
}

// targetPrefix returns the address range a normalized identifier denotes, if
// it is an IP address or a CIDR.
func targetPrefix(normalized string) (netip.Prefix, bool) {
	if p, err := netip.ParsePrefix(normalized); err == nil {
		return p, true
	}
	if a, err := netip.ParseAddr(normalized); err == nil {
		return netip.PrefixFrom(a, a.BitLen()), true
	}
	return netip.Prefix{}, false
}

// isHostname reports whether a normalized identifier is a DNS name.
func isHostname(normalized string) bool {
	_, isIP := targetPrefix(normalized)
	return !isIP && strings.Contains(normalized, ".") && !strings.ContainsAny(normalized, ":/")
}

// covers reports whether exclusion x (normalized) covers target t
// (normalized): same identifier, a sub-domain of an excluded domain, or an
// address range overlapping an excluded range.
// Covers reports whether the normalized exclusion x covers the normalized
// target t, with the rules of the decision point: the same identifier, an
// overlapping range, or a sub-domain of a name. Exported so that the blue
// module applies exactly the same exclusions (docs/ghost/BLUE-SOCLE.md §4).
func Covers(x, t string) bool { return covers(x, t) }

func covers(x, t string) bool {
	if x == t {
		return true
	}
	if xp, ok := targetPrefix(x); ok {
		tp, ok := targetPrefix(t)
		return ok && xp.Overlaps(tp)
	}
	return isHostname(x) && isHostname(t) && strings.HasSuffix(t, "."+x)
}

// normalizeSubject canonicalises a requester or approver identity. Only
// printable ASCII without spaces is accepted, so invisible or look-alike
// characters cannot make one person count as two.
func normalizeSubject(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if s == "" || len(s) > maxSubjectLen {
		return "", false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e {
			return "", false
		}
	}
	return strings.ToLower(s), true
}

// validUTF8Request reports whether every string of req is valid UTF-8.
// encoding/json replaces invalid bytes with U+FFFD, so two requests differing
// only in invalid bytes would share a digest, and an approval given for one
// would release the other (§7).
func validUTF8Request(ss ...string) bool {
	for _, s := range ss {
		if !utf8.ValidString(s) {
			return false
		}
	}
	return true
}

// NormalizeSubject is the exported form of the identity canonicalisation the
// decision point applies to requesters and approvers. Components that record
// or count identities (e.g. the approval service) must use it, so that the
// identity they store is the one the decision point compares.
func NormalizeSubject(s string) (string, bool) { return normalizeSubject(s) }
