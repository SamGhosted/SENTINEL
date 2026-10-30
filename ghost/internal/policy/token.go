package policy

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
)

const maxAddresses = 4096

// KeyID derives the identifier of a token verification key.
func KeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:8])
}

// IssueToken turns an Allow decision into a short-lived signed token. It does
// not trust d: it checks that d matches req, then evaluates req again so a
// forged or stale decision (kill switch engaged, approval revoked, mandate
// expired since) cannot yield a token. Targets are re-resolved here; the
// addresses supplied by an engine are never used. The issuance is journaled
// before the token is returned.
func (e *Engine) IssueToken(ctx context.Context, req model.ActionRequest, d model.Decision) (model.ExecutionToken, error) {
	if d.Outcome != model.Allow {
		return model.ExecutionToken{}, fmt.Errorf("policy: no token for a %q decision", d.Outcome)
	}
	if d.RequestDigest != req.Digest() || d.RequestID != req.ID {
		return model.ExecutionToken{}, errors.New("policy: decision does not match the request")
	}
	if d.PolicyVersion != e.pols.version {
		return model.ExecutionToken{}, errors.New("policy: decision was made under another policy version")
	}

	ev := e.evaluate(ctx, req)
	if ev.decision.Outcome != model.Allow {
		e.journalToken(ctx, req, "token.refused", map[string]string{
			"reasons": strings.Join(ev.decision.Reasons, "; "),
		})
		return model.ExecutionToken{}, fmt.Errorf("policy: request no longer allowed: %s", strings.Join(ev.decision.Reasons, "; "))
	}

	addrs, err := e.resolveTargets(ctx, req, ev)
	if err != nil {
		e.journalToken(ctx, req, "token.refused", map[string]string{"reasons": err.Error()})
		return model.ExecutionToken{}, err
	}
	ports, err := tokenPorts(req, ev.info)
	if err != nil {
		e.journalToken(ctx, req, "token.refused", map[string]string{"reasons": err.Error()})
		return model.ExecutionToken{}, err
	}

	now := e.cfg.Clock.Now()
	expires := now.Add(e.cfg.TokenTTL)
	if ev.mandate.NotAfter.Before(expires) {
		expires = ev.mandate.NotAfter
	}
	rate := ev.mandate.Rules.MaxRequestsPerSecond
	if r, err := strconv.Atoi(req.Params["rate_rps"]); err == nil && r > 0 && r < rate {
		rate = r
	}
	tok := model.ExecutionToken{
		RequestID: req.ID, RequestDigest: req.Digest(), Addresses: addrs, Ports: ports,
		MaxRate: rate, IssuedAt: now, ExpiresAt: expires, KeyID: e.keyID,
	}
	tok.Signature = ed25519.Sign(e.cfg.SigningKey, tokenSigningBytes(tok))

	if err := e.journalToken(ctx, req, "token.issued", map[string]string{
		"request_digest": hex.EncodeToString(tok.RequestDigest[:]),
		"addresses":      strconv.Itoa(len(addrs)),
		"expires_at":     expires.UTC().Format(time.RFC3339),
		"key_id":         tok.KeyID,
	}); err != nil {
		return model.ExecutionToken{}, fmt.Errorf("policy: journaling token issuance: %w", err)
	}
	return tok, nil
}

func (e *Engine) journalToken(ctx context.Context, req model.ActionRequest, kind string, data map[string]string) error {
	_, err := e.cfg.Ledger.Append(ctx, audit.Event{
		Time: e.cfg.Clock.Now(), Actor: actor, Kind: kind,
		MandateID: req.MandateID, RequestID: req.ID, Data: data,
	})
	return err
}

// resolveTargets re-resolves every target and checks the result against its
// asset (DNS rebinding protection, §4.2). It returns a sorted, deduplicated
// list of addresses or prefixes.
func (e *Engine) resolveTargets(ctx context.Context, req model.ActionRequest, ev evaluation) ([]string, error) {
	var excl []netip.Prefix
	for _, x := range ev.mandate.Exclusions {
		if p, ok := parseAddrOrPrefix(strings.TrimSpace(x)); ok {
			excl = append(excl, p)
		}
	}
	set := map[string]bool{}
	for i, t := range req.Targets {
		raw, err := e.cfg.Resolver.Resolve(ctx, t)
		if err != nil {
			return nil, fmt.Errorf("policy: cannot resolve target %q: %w", truncate(t), err)
		}
		got, err := checkResolved(ev.assets[i], raw, excl)
		if err != nil {
			return nil, fmt.Errorf("policy: target %q: %w", truncate(t), err)
		}
		for _, a := range got {
			set[a] = true
		}
	}
	if len(set) > maxAddresses {
		return nil, fmt.Errorf("policy: targets resolve to more than %d addresses", maxAddresses)
	}
	out := make([]string, 0, len(set))
	for a := range set {
		out = append(out, a)
	}
	sort.Strings(out)
	return out, nil
}

func parseAddrOrPrefix(s string) (netip.Prefix, bool) {
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Masked(), true
	}
	if a, err := netip.ParseAddr(s); err == nil {
		a = a.Unmap()
		return netip.PrefixFrom(a, a.BitLen()), true
	}
	return netip.Prefix{}, false
}

func checkResolved(asset model.Asset, raw []string, excluded []netip.Prefix) ([]string, error) {
	if len(raw) == 0 {
		return nil, errors.New("resolves to no address")
	}
	var scope netip.Prefix
	isRange := asset.Kind == model.AssetIPRange
	if isRange {
		p, err := netip.ParsePrefix(asset.Identifier)
		if err != nil {
			return nil, errors.New("asset range is not a valid CIDR")
		}
		scope = p.Masked()
	}
	out := make([]string, 0, len(raw))
	for _, s := range raw {
		p, ok := parseAddrOrPrefix(strings.TrimSpace(s))
		if !ok || (p.Addr().Zone() != "") {
			return nil, fmt.Errorf("unparsable resolved address %q", truncate(s))
		}
		if isRange {
			if p.Bits() < scope.Bits() || !scope.Contains(p.Addr()) {
				return nil, fmt.Errorf("resolved address %s is outside range %s", p, scope)
			}
		} else {
			a := p.Addr()
			if p.Bits() != a.BitLen() {
				return nil, fmt.Errorf("resolved prefix %s for a non-range asset", p)
			}
			if a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() || a.IsMulticast() || a.IsUnspecified() {
				return nil, fmt.Errorf("resolved address %s is not routable", a)
			}
		}
		for _, x := range excluded {
			if x.Contains(p.Addr()) {
				return nil, fmt.Errorf("resolved address %s falls in an excluded range", p)
			}
		}
		if p.Bits() == p.Addr().BitLen() {
			out = append(out, p.Addr().String())
		} else {
			out = append(out, p.String())
		}
	}
	return out, nil
}

func tokenPorts(req model.ActionRequest, info TechniqueInfo) ([]int, error) {
	raw, ok := req.Params["ports"]
	if !ok {
		return append([]int(nil), info.DefaultPorts...), nil
	}
	set := map[int]bool{}
	for _, f := range strings.Split(raw, ",") {
		n, err := strconv.Atoi(strings.TrimSpace(f))
		if err != nil || n < 1 || n > 65535 {
			return nil, fmt.Errorf("policy: invalid port %q", truncate(f))
		}
		set[n] = true
	}
	out := make([]int, 0, len(set))
	for n := range set {
		out = append(out, n)
	}
	sort.Ints(out)
	return out, nil
}

// tokenSigningBytes is the canonical encoding that is signed: a domain
// separator, then length-prefixed fields in a fixed order. Lists are encoded
// as given; IssueToken sorts them first.
func tokenSigningBytes(t model.ExecutionToken) []byte {
	b := []byte("ghost.execution-token.v1\x00")
	str := func(s string) {
		b = binary.AppendUvarint(b, uint64(len(s)))
		b = append(b, s...)
	}
	u64 := func(n uint64) { b = binary.BigEndian.AppendUint64(b, n) }
	str(t.RequestID)
	b = append(b, t.RequestDigest[:]...)
	u64(uint64(len(t.Addresses)))
	for _, a := range t.Addresses {
		str(a)
	}
	u64(uint64(len(t.Ports)))
	for _, p := range t.Ports {
		u64(uint64(int64(p)))
	}
	u64(uint64(int64(t.MaxRate)))
	u64(uint64(t.IssuedAt.UnixNano()))
	u64(uint64(t.ExpiresAt.UnixNano()))
	str(t.KeyID)
	return b
}

// VerifyToken checks the signature and validity window of a token. The egress
// controller calls it with the public key of the instance.
func VerifyToken(pub ed25519.PublicKey, t model.ExecutionToken, now time.Time) error {
	if len(pub) != ed25519.PublicKeySize {
		return errors.New("policy: invalid verification key")
	}
	if t.KeyID != KeyID(pub) {
		return errors.New("policy: token signed by another key")
	}
	if !ed25519.Verify(pub, tokenSigningBytes(t), t.Signature) {
		return errors.New("policy: invalid token signature")
	}
	if !t.ExpiresAt.After(t.IssuedAt) {
		return errors.New("policy: token has an empty validity window")
	}
	if now.Before(t.IssuedAt) {
		return errors.New("policy: token not yet valid")
	}
	if !now.Before(t.ExpiresAt) {
		return errors.New("policy: token expired")
	}
	return nil
}
