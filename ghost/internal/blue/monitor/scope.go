// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package monitor

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/mandate"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
)

// MandateReader reads published mandates (app.MandateBook satisfies it).
type MandateReader interface {
	Mandate(ctx context.Context, id string) (model.Mandate, error)
}

// AssetReader reads declared assets (policy.MemStore satisfies it).
type AssetReader interface {
	Asset(ctx context.Context, id string) (model.Asset, error)
}

// KillSwitch reports whether an organization's stop, or the instance-wide
// one (policy.GlobalKillSwitch), is engaged. A read error refuses the batch.
type KillSwitch interface {
	Engaged(ctx context.Context, orgID string) (bool, error)
}

// Batch-level refusals.
var (
	ErrUnknownSource   = errors.New("monitor: unknown source")
	ErrMandateInactive = errors.New("monitor: the source's mandate is not active for its organization")
	ErrStopped         = errors.New("monitor: the organization's kill switch is engaged")
	ErrStore           = errors.New("monitor: decision data unavailable")
)

// scope is what a source may report on, resolved for one batch.
type scope struct {
	mandate    model.Mandate
	exact      map[string]string // normalized identifier -> asset ID
	ranges     []scopeRange
	exclusions []string        // normalized, matched with policy.Covers
	exclIDs    map[string]bool // raw exclusions, matched against asset IDs
}

type scopeRange struct {
	prefix  netip.Prefix
	assetID string
}

// loadScope checks that the source's mandate allows monitoring now and
// resolves its assets. Like the decision point, it only trusts an asset that
// carries its own ID and the mandate's organization, and it never widens an
// identifier: a name matches itself only, an address matches itself or a
// declared range.
func loadScope(ctx context.Context, spec SourceSpec, now time.Time, mr MandateReader, ar AssetReader, ks KillSwitch) (*scope, error) {
	m, err := mr.Mandate(ctx, spec.MandateID)
	if errors.Is(err, policy.ErrNotFound) || errors.Is(err, mandate.ErrNoValidSignature) {
		return nil, ErrMandateInactive
	}
	if err != nil {
		return nil, fmt.Errorf("%w: mandate: %v", ErrStore, err)
	}
	if m.ID != spec.MandateID || m.OrgID != spec.Org || !m.MaxLevel.Valid() || !m.ActiveAt(now) {
		return nil, ErrMandateInactive
	}
	// The organization's stop and the instance-wide one both apply.
	for _, id := range []string{spec.Org, policy.GlobalKillSwitch} {
		on, err := ks.Engaged(ctx, id)
		if err != nil {
			return nil, fmt.Errorf("%w: kill switch: %v", ErrStore, err)
		}
		if on {
			return nil, ErrStopped
		}
	}
	// Exclusions follow the decision point: one that cannot be read makes
	// the mandate unusable (a misread exclusion would put an excluded host
	// back in scope), and an exclusion also matches an asset by its ID.
	s := &scope{mandate: m, exact: map[string]string{}, exclIDs: map[string]bool{}}
	for _, x := range m.Exclusions {
		n, err := policy.NormalizeTarget(x)
		if err != nil {
			return nil, ErrMandateInactive
		}
		s.exclusions = append(s.exclusions, n)
		s.exclIDs[x] = true
	}
	for _, id := range m.AssetIDs {
		a, err := ar.Asset(ctx, id)
		if errors.Is(err, policy.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("%w: asset: %v", ErrStore, err)
		}
		if a.ID != id || a.OrgID != m.OrgID {
			continue
		}
		n, err := policy.NormalizeTarget(a.Identifier)
		if err != nil {
			continue
		}
		if strings.Contains(n, "/") {
			if p, err := netip.ParsePrefix(n); err == nil {
				s.ranges = append(s.ranges, scopeRange{prefix: p, assetID: a.ID})
			}
			continue
		}
		if _, dup := s.exact[n]; !dup {
			s.exact[n] = a.ID
		}
	}
	return s, nil
}

// attribute returns the asset a normalized host belongs to, or the reason it
// is refused. An exclusion wins over any match: one that covers the host
// (same identifier, range, parent domain) or names the matched asset.
func (s *scope) attribute(host string) (string, Reason) {
	for _, x := range s.exclusions {
		if policy.Covers(x, host) {
			return "", ReasonExcluded
		}
	}
	id, ok := s.exact[host]
	if !ok {
		if addr, err := netip.ParseAddr(host); err == nil {
			for _, r := range s.ranges {
				if r.prefix.Contains(addr) {
					id, ok = r.assetID, true
					break
				}
			}
		}
	}
	if !ok {
		return "", ReasonOutOfScope
	}
	if s.exclIDs[id] {
		return "", ReasonExcluded
	}
	return id, ""
}
