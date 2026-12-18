// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package policy

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/SamGhosted/SENTINEL/ghost/internal/pqsig"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
)

const maxAddresses = 4096

// knownProtocols are the protocols a token may permit.
var knownProtocols = map[string]bool{"tcp": true, "udp": true, "icmp": true}

// specialPrefixes are never valid destinations, whatever the mandate says:
// "this network", loopback, link-local (cloud metadata), multicast and
// broadcast. A range asset overlapping one of them is refused too, which also
// rules out absurd ranges such as 0.0.0.0/0.
var specialPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("255.255.255.255/32"),
	netip.MustParsePrefix("::/128"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("::ffff:0:0/96"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("ff00::/8"),
}

// KeyID derives the identifier of a token verification key.
func KeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:8])
}

// IssueToken turns an Allow decision into a short-lived signed token. It does
// not trust d: it checks that d matches req, then evaluates req again so a
// forged or stale decision (kill switch engaged, approval revoked, mandate
// expired since) cannot yield a token. Targets are re-resolved here; the
// addresses supplied by an engine are never used. One request digest yields
// at most one token, and the token's rate is reserved against the mandate
// budget until it expires. The issuance is journaled before the token is
// returned.
func (e *Engine) IssueToken(ctx context.Context, req model.ActionRequest, d model.Decision) (model.ExecutionToken, error) {
	if d.Outcome != model.Allow {
		return model.ExecutionToken{}, fmt.Errorf("policy: no token for a %q decision", d.Outcome)
	}
	if digest, err := req.CheckedDigest(); err != nil || d.RequestDigest != digest || d.RequestID != req.ID {
		return model.ExecutionToken{}, errors.New("policy: decision does not match the request")
	}
	if d.PolicyVersion != e.pols.version {
		return model.ExecutionToken{}, errors.New("policy: decision was made under another policy version")
	}

	ev := e.evaluate(ctx, req)
	if ev.decision.Outcome != model.Allow {
		return e.refuseToken(ctx, req, fmt.Errorf("policy: request no longer allowed: %s", strings.Join(ev.decision.Reasons, "; ")))
	}
	// One instant for the whole issuance: the one the rules were checked at.
	now := ev.decision.DecidedAt

	addrs, err := e.resolveTargets(ctx, req, ev)
	if err != nil {
		return e.refuseToken(ctx, req, err)
	}
	ports, protocols, err := tokenPorts(req, ev.info)
	if err != nil {
		return e.refuseToken(ctx, req, err)
	}

	expires := now.Add(e.cfg.TokenTTL)
	if ev.mandate.NotAfter.Before(expires) {
		expires = ev.mandate.NotAfter
	}
	if !ev.proofUntil.IsZero() && ev.proofUntil.Before(expires) {
		expires = ev.proofUntil
	}
	if !ev.frameUntil.IsZero() && ev.frameUntil.Before(expires) {
		expires = ev.frameUntil // never outlive the announced dates or the maintenance window
	}
	rate := ev.mandate.Rules.MaxRequestsPerSecond
	declared := ev.rate > 0
	if declared && ev.rate < rate {
		rate = ev.rate
	}
	if !declared {
		// A request that declares no rate used to reserve the whole budget
		// of its mandate until its token expired, freezing every other
		// request on it (lab, 28 November 2026). It is now capped, and the
		// cap is journaled before the reservation (fail closed).
		capRate := e.cfg.UndeclaredRate
		if capRate <= 0 {
			capRate = DefaultUndeclaredRate
		}
		if capRate < rate {
			rate = capRate
		}
		if err := e.journalToken(ctx, req, "token.rate.undeclared", map[string]string{
			"capped_rate": strconv.Itoa(rate), "mandate_budget": strconv.Itoa(ev.mandate.Rules.MaxRequestsPerSecond),
			"note": "request without rate_rps: token capped instead of reserving the whole mandate budget",
		}); err != nil {
			return model.ExecutionToken{}, fmt.Errorf("policy: journaling the rate cap: %w", err)
		}
	}
	tok := model.ExecutionToken{
		RequestID: req.ID, RequestDigest: ev.decision.RequestDigest, MandateID: ev.mandate.ID,
		Addresses: addrs, Ports: ports, Protocols: protocols,
		MaxRate: rate, IssuedAt: now, ExpiresAt: expires, KeyID: e.keyID,
	}
	if err := e.cfg.Issuances.Reserve(ctx, Reservation{
		MandateID: ev.mandate.ID, RequestDigest: tok.RequestDigest, Rate: rate,
		Budget: ev.mandate.Rules.MaxRequestsPerSecond, Until: expires,
	}, now); err != nil {
		return e.refuseToken(ctx, req, fmt.Errorf("policy: reserving token: %w", err))
	}
	sig, err := e.hybrid.Sign("ghost.policy.v1", tokenSigningBytes(tok))
	if err != nil {
		return e.refuseToken(ctx, req, fmt.Errorf("policy: signing token: %w", err))
	}
	tok.Signature = sig

	if err := e.journalToken(ctx, req, "token.issued", map[string]string{
		"request_digest": hex.EncodeToString(tok.RequestDigest[:]),
		"addresses":      strings.Join(truncateAll(addrs), ","),
		"ports":          strconv.Itoa(len(ports)),
		"protocols":      strings.Join(protocols, ","),
		"max_rate":       strconv.Itoa(rate),
		"rate_declared":  strconv.FormatBool(declared),
		"expires_at":     expires.UTC().Format(time.RFC3339Nano),
		"key_id":         tok.KeyID,
	}); err != nil {
		return model.ExecutionToken{}, fmt.Errorf("policy: journaling token issuance: %w", err)
	}
	return tok, nil
}

// refuseToken journals a refusal and returns cause. If the refusal itself
// cannot be journaled, both errors are returned: the caller is refused either
// way, but the ledger failure is not hidden.
func (e *Engine) refuseToken(ctx context.Context, req model.ActionRequest, cause error) (model.ExecutionToken, error) {
	if err := e.journalToken(ctx, req, "token.refused", map[string]string{"reasons": truncate(cause.Error())}); err != nil {
		return model.ExecutionToken{}, errors.Join(cause, fmt.Errorf("policy: journaling token refusal: %w", err))
	}
	return model.ExecutionToken{}, cause
}

func (e *Engine) journalToken(ctx context.Context, req model.ActionRequest, kind string, data map[string]string) error {
	_, err := e.cfg.Ledger.Append(ctx, audit.Event{
		Time: e.cfg.Clock.Now(), Actor: actor, Kind: kind,
		MandateID: req.MandateID, RequestID: req.ID, Data: data,
	})
	return err
}

// tokenScope lists the ranges a token may reach at L2 and above: the mandate
// assets given by address or CIDR that have a valid ownership proof, plus the
// addresses of fragile assets given by name (resolved here so a range target
// cannot reach them unnoticed).
func (e *Engine) tokenScope(ctx context.Context, ev evaluation, resolveFragile bool) (ranges, fragile []netip.Prefix, err error) {
	for _, s := range ev.scope {
		if s.prefix.IsValid() {
			if !s.proofUntil.IsZero() {
				ranges = append(ranges, s.prefix)
			}
			if s.asset.Fragile {
				fragile = append(fragile, s.prefix)
			}
			continue
		}
		if !resolveFragile || !s.asset.Fragile || !isHostname(s.identifier) {
			continue
		}
		raw, err := e.cfg.Resolver.Resolve(ctx, s.identifier)
		if err != nil {
			return nil, nil, fmt.Errorf("policy: cannot resolve fragile asset %q: %w", truncate(s.identifier), err)
		}
		for _, r := range raw {
			a, err := netip.ParseAddr(strings.TrimSpace(r))
			if err != nil {
				return nil, nil, fmt.Errorf("policy: fragile asset %q: unparsable address", truncate(s.identifier))
			}
			a = a.Unmap()
			fragile = append(fragile, netip.PrefixFrom(a, a.BitLen()))
		}
	}
	return ranges, fragile, nil
}

// resolveTargets resolves every target itself and checks each resulting
// address (DNS rebinding protection, §4.2):
//   - a target given by address or CIDR is used as is, never resolved;
//   - a name must resolve to plain unicast addresses;
//   - no address may be special (loopback, link-local, multicast…) or
//     overlap an exclusion of the mandate;
//   - from L2, every address must lie inside a range of the mandate with a
//     valid ownership proof: owning a name does not prove owning the
//     machine it points to (shared hosting, CDN, or a rebound name);
//   - at L1, a name must resolve to public addresses only;
//   - an address reaching a fragile asset obeys §12.2.
//
// It returns a sorted, deduplicated list of addresses or prefixes.
func (e *Engine) resolveTargets(ctx context.Context, req model.ActionRequest, ev evaluation) ([]string, error) {
	var excl []netip.Prefix
	for _, x := range ev.exclusions {
		if p, ok := targetPrefix(x); ok {
			excl = append(excl, p)
		}
	}
	fragileOK := (req.Level <= model.L1 || (ev.mandate.Rules.FragileAllowed && ev.fragileUncovered == 0)) && ev.info.FragileSafe
	ranges, fragile, err := e.tokenScope(ctx, ev, !fragileOK)
	if err != nil {
		return nil, err
	}

	set := map[netip.Prefix]bool{}
	for _, t := range ev.targets {
		var got []netip.Prefix
		byName := false
		if p, ok := targetPrefix(t); ok {
			got = []netip.Prefix{p}
		} else {
			byName = true
			raw, err := e.cfg.Resolver.Resolve(ctx, t)
			if err != nil {
				return nil, fmt.Errorf("policy: cannot resolve target %q: %w", truncate(t), err)
			}
			if len(raw) == 0 {
				return nil, fmt.Errorf("policy: target %q resolves to no address", truncate(t))
			}
			for _, r := range raw {
				a, err := netip.ParseAddr(strings.TrimSpace(r))
				if err != nil || a.Zone() != "" {
					return nil, fmt.Errorf("policy: target %q: unparsable resolved address %q", truncate(t), truncate(r))
				}
				a = a.Unmap()
				got = append(got, netip.PrefixFrom(a, a.BitLen()))
			}
		}
		for _, p := range got {
			if err := checkDestination(p, byName, req.Level, excl, ranges); err != nil {
				return nil, fmt.Errorf("policy: target %q: %w", truncate(t), err)
			}
			if !fragileOK && overlapsAny(fragile, p) {
				return nil, fmt.Errorf("policy: target %q reaches a fragile asset (%s)", truncate(t), p)
			}
			set[p] = true
		}
	}
	if len(set) > maxAddresses {
		return nil, fmt.Errorf("policy: targets resolve to more than %d addresses", maxAddresses)
	}
	out := make([]string, 0, len(set))
	for p := range set {
		out = append(out, prefixString(p))
	}
	sort.Strings(out)
	return out, nil
}

func checkDestination(p netip.Prefix, byName bool, level model.Level, excl []netip.Prefix, ranges []netip.Prefix) error {
	if overlapsAny(specialPrefixes, p) {
		return fmt.Errorf("address %s is not a valid destination", prefixString(p))
	}
	if overlapsAny(excl, p) {
		return fmt.Errorf("address %s overlaps an excluded range", prefixString(p))
	}
	if level >= model.L2 {
		for _, r := range ranges {
			if r.Bits() <= p.Bits() && r.Contains(p.Addr()) {
				return nil
			}
		}
		return fmt.Errorf("address %s is outside every proven IP range of the mandate", prefixString(p))
	}
	if byName && (p.Addr().IsPrivate() || !p.Addr().IsGlobalUnicast()) {
		return fmt.Errorf("name resolves to non-public address %s", prefixString(p))
	}
	return nil
}

func overlapsAny(list []netip.Prefix, p netip.Prefix) bool {
	for _, x := range list {
		if x.Overlaps(p) {
			return true
		}
	}
	return false
}

func prefixString(p netip.Prefix) string {
	if p.IsSingleIP() {
		return p.Addr().String()
	}
	return p.String()
}

// ParsePortRange reads one element of the "ports" parameter: a port
// ("443") or an inclusive range ("1-1024"), each port in 1..65535 and the
// range in increasing order (C11).
func ParsePortRange(f string) (lo, hi int, err error) {
	f = strings.TrimSpace(f)
	a, b, isRange := strings.Cut(f, "-")
	lo, err1 := strconv.Atoi(strings.TrimSpace(a))
	hi, err2 := lo, error(nil)
	if isRange {
		hi, err2 = strconv.Atoi(strings.TrimSpace(b))
	}
	if err1 != nil || err2 != nil || lo < 1 || hi > 65535 || lo > hi {
		return 0, 0, fmt.Errorf("policy: invalid port %q (a port 1-65535 or a range such as 1-1024)", truncate(f))
	}
	return lo, hi, nil
}

// errNoPort: the request asks for tcp or udp, sets no "ports", and its
// technique declares no default port.
var errNoPort = errors.New("policy: no port for a tcp or udp token")

// tokenPorts reads the "ports" and "protocols" parameters (defaults: the
// technique's declared ports, and its declared protocols, else tcp). A token for tcp or udp with no port
// is refused: an empty list must never be read as "every port".
func tokenPorts(req model.ActionRequest, info TechniqueInfo) ([]int, []string, error) {
	protocols := []string{"tcp"}
	if len(info.DefaultProtocols) > 0 {
		protocols = append([]string(nil), info.DefaultProtocols...)
		sort.Strings(protocols)
		for _, p := range protocols {
			if !knownProtocols[p] {
				return nil, nil, fmt.Errorf("policy: technique declares invalid protocol %q", truncate(p))
			}
		}
	}
	if raw, ok := req.Params["protocols"]; ok {
		set := map[string]bool{}
		for _, f := range strings.Split(raw, ",") {
			p := strings.ToLower(strings.TrimSpace(f))
			if !knownProtocols[p] {
				return nil, nil, fmt.Errorf("policy: invalid protocol %q", truncate(f))
			}
			set[p] = true
		}
		protocols = protocols[:0]
		for p := range set {
			protocols = append(protocols, p)
		}
		sort.Strings(protocols)
	}
	var ports []int
	if raw, ok := req.Params["ports"]; ok {
		set := map[int]bool{}
		for _, f := range strings.Split(raw, ",") {
			lo, hi, err := ParsePortRange(f)
			if err != nil {
				return nil, nil, err
			}
			for n := lo; n <= hi; n++ {
				set[n] = true
			}
		}
		for n := range set {
			ports = append(ports, n)
		}
	} else {
		for _, n := range info.DefaultPorts {
			if n < 1 || n > 65535 {
				return nil, nil, fmt.Errorf("policy: technique declares invalid port %d", n)
			}
			if !slices.Contains(ports, n) {
				ports = append(ports, n)
			}
		}
	}
	sort.Ints(ports)
	if len(ports) == 0 && (slices.Contains(protocols, "tcp") || slices.Contains(protocols, "udp")) {
		return nil, nil, errNoPort
	}
	return ports, protocols, nil
}

// tokenSigningBytes is the canonical encoding that is signed: a domain
// separator, then fields in a fixed order, strings length-prefixed, lists
// count-prefixed, integers fixed-width big-endian, times as Unix seconds plus
// nanoseconds (no overflow, no time zone). Every field of the token except
// the signature is covered, so no two different tokens share an encoding.
// Lists are encoded as given; IssueToken sorts them and VerifyToken requires
// them sorted.
func tokenSigningBytes(t model.ExecutionToken) []byte {
	b := []byte("ghost.execution-token.v2\x00")
	str := func(s string) {
		b = binary.BigEndian.AppendUint64(b, uint64(len(s)))
		b = append(b, s...)
	}
	u64 := func(n uint64) { b = binary.BigEndian.AppendUint64(b, n) }
	// Signed values are encoded as their two's complement bit pattern, which
	// is a bijection from int64 to uint64: no information is lost.
	i64 := func(n int64) { u64(uint64(n)) } // #nosec G115 -- deliberate bijective reinterpretation
	tm := func(x time.Time) {
		i64(x.Unix())
		b = binary.BigEndian.AppendUint32(b, uint32(x.Nanosecond())) // #nosec G115 -- Nanosecond is in [0, 1e9)
	}
	str(t.RequestID)
	b = append(b, t.RequestDigest[:]...)
	str(t.MandateID)
	u64(uint64(len(t.Addresses)))
	for _, a := range t.Addresses {
		str(a)
	}
	u64(uint64(len(t.Ports)))
	for _, p := range t.Ports {
		i64(int64(p))
	}
	u64(uint64(len(t.Protocols)))
	for _, p := range t.Protocols {
		str(p)
	}
	i64(int64(t.MaxRate))
	tm(t.IssuedAt)
	tm(t.ExpiresAt)
	str(t.KeyID)
	return b
}

// VerifyToken checks the signature, the validity window and the shape of a
// token. The egress controller calls it with the public key of the instance.
// It does not prevent replay within the validity window: the egress
// controller binds a token to one execution.
func VerifyToken(pub ed25519.PublicKey, t model.ExecutionToken, now time.Time) error {
	if !pqsig.ValidPublicKey(pub) {
		return errors.New("policy: invalid verification key")
	}
	if t.KeyID != KeyID(pub) {
		return errors.New("policy: token signed by another key")
	}
	if !pqsig.VerifyAny(pub, "ghost.policy.v1", tokenSigningBytes(t), t.Signature) {
		return errors.New("policy: invalid token signature")
	}
	if err := checkTokenShape(t); err != nil {
		return err
	}
	if now.Before(t.IssuedAt) {
		return errors.New("policy: token not yet valid")
	}
	if !now.Before(t.ExpiresAt) {
		return errors.New("policy: token expired")
	}
	return nil
}

// checkTokenShape rejects a token IssueToken would never produce, even if
// correctly signed (defence in depth against a signing-path bug).
func checkTokenShape(t model.ExecutionToken) error {
	switch {
	case t.RequestID == "" || t.MandateID == "":
		return errors.New("policy: token without request or mandate")
	case t.IssuedAt.IsZero() || !t.ExpiresAt.After(t.IssuedAt):
		return errors.New("policy: token has an empty validity window")
	case t.ExpiresAt.Sub(t.IssuedAt) > MaxTokenTTL:
		return errors.New("policy: token lifetime above the maximum")
	case t.MaxRate <= 0:
		return errors.New("policy: token without a rate limit")
	case len(t.Addresses) == 0 || len(t.Addresses) > maxAddresses:
		return errors.New("policy: token without destinations")
	case len(t.Protocols) == 0:
		return errors.New("policy: token without protocols")
	}
	for i, a := range t.Addresses {
		n, err := NormalizeTarget(a)
		if err != nil || n != a || (i > 0 && t.Addresses[i-1] >= a) {
			return errors.New("policy: token addresses not canonical")
		}
		if _, ok := targetPrefix(a); !ok {
			return errors.New("policy: token address is not an IP address or range")
		}
	}
	for i, p := range t.Ports {
		if p < 1 || p > 65535 || (i > 0 && t.Ports[i-1] >= p) {
			return errors.New("policy: token ports not canonical")
		}
	}
	for i, p := range t.Protocols {
		if !knownProtocols[p] || (i > 0 && t.Protocols[i-1] >= p) {
			return errors.New("policy: token protocols not canonical")
		}
	}
	return nil
}

// ReleaseToken gives the rate a token reserved back to its mandate's budget
// once its execution is over (C11). The orchestrator calls it only after the
// egress controller has retired the token (no connection can be opened with
// it any more) and the engine has returned. The release is journaled first
// (token.released); if it cannot be, nothing is released and the budget
// stays reserved until the token expires (fail closed: the safe side). The
// digest stays issued: the token can never be replaced by a second one.
// A token that is not genuine is refused; an expired one holds nothing.
func (e *Engine) ReleaseToken(ctx context.Context, t model.ExecutionToken) error {
	rel, ok := e.cfg.Issuances.(IssuanceReleaser)
	if !ok {
		return nil // the store keeps reservations until expiry
	}
	now := e.cfg.Clock.Now()
	if !now.Before(t.ExpiresAt) {
		return nil
	}
	if err := VerifyToken(ed25519.PublicKey(e.hybrid.Public().Bytes()), t, now); err != nil {
		return fmt.Errorf("policy: release refused: %w", err)
	}
	if _, err := e.cfg.Ledger.Append(ctx, audit.Event{
		Time: now, Actor: actor, Kind: "token.released",
		MandateID: t.MandateID, RequestID: t.RequestID,
		Data: map[string]string{"request_digest": hex.EncodeToString(t.RequestDigest[:]), "rate": strconv.Itoa(t.MaxRate)},
	}); err != nil {
		return fmt.Errorf("policy: journaling token release: %w", err)
	}
	if err := rel.Release(ctx, t.MandateID, t.RequestDigest, now); err != nil {
		return fmt.Errorf("policy: releasing token reservation: %w", err)
	}
	return nil
}
