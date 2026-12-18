// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package ownership

import (
	"context"
	"fmt"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
)

// DNSRecordPrefix is the label under which the token TXT record is published.
const DNSRecordPrefix = "_ghost-verification."

// Resolver is the subset of *net.Resolver the DNS verifier needs, so tests can
// inject a fake. *net.Resolver satisfies it.
type Resolver interface {
	LookupTXT(ctx context.Context, name string) ([]string, error)
}

// DNSVerifier proves ownership of a domain by a TXT record at
// _ghost-verification.<domain> whose value is the token, optionally prefixed
// by TokenPrefix. The character-strings of one TXT record are joined by the
// resolver (*net.Resolver does), so a token split inside one record matches;
// a token split across several records does not.
type DNSVerifier struct {
	Resolver Resolver      // required
	Validity time.Duration // validity of a successful proof; DefaultValidity if zero
	Timeout  time.Duration // per-lookup timeout; 10s if zero
	Now      func() time.Time
}

func (v *DNSVerifier) Verify(ctx context.Context, asset model.Asset, token string) (model.OwnershipProof, error) {
	const method = model.ProofDNSTXT
	if err := checkToken(token); err != nil {
		return failed(asset, method, token, err)
	}
	if asset.Kind != model.AssetDomain {
		return failed(asset, method, token, ErrWrongAssetKind)
	}
	domain, err := normalizeHostname(asset.Identifier)
	if err != nil {
		return failed(asset, method, token, err)
	}
	if v.Resolver == nil {
		return failed(asset, method, token, fmt.Errorf("ownership: no DNS resolver configured"))
	}
	timeout := v.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	records, err := v.Resolver.LookupTXT(ctx, DNSRecordPrefix+domain)
	if err != nil {
		return failed(asset, method, token, fmt.Errorf("ownership: TXT lookup for %s: %w", domain, err))
	}
	for _, r := range records {
		if matchToken(r, token) {
			return succeeded(asset, method, token, clock(v.Now), v.Validity), nil
		}
	}
	return failed(asset, method, token, ErrTokenNotFound)
}
