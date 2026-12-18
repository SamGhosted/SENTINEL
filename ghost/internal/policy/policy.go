// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package policy is GHOST's single decision point (PDP).
// See docs/ghost/ARCHITECTURE.md §4 and §7.
package policy

import (
	"context"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
)

// DecisionPoint evaluates every action request. It is the only component
// allowed to issue execution tokens.
type DecisionPoint interface {
	Decide(ctx context.Context, req model.ActionRequest) (model.Decision, error)
	IssueToken(ctx context.Context, req model.ActionRequest, d model.Decision) (model.ExecutionToken, error)
}

// The stores below are the decision point's inputs. In-memory versions are
// enough for v0; persistent ones come later.

type MandateStore interface {
	Mandate(ctx context.Context, id string) (model.Mandate, error)
}

type AssetStore interface {
	Asset(ctx context.Context, id string) (model.Asset, error)
	AssetByIdentifier(ctx context.Context, orgID, identifier string) (model.Asset, error)
	Proofs(ctx context.Context, assetID string) ([]model.OwnershipProof, error)
}

type ApprovalStore interface {
	Approvals(ctx context.Context, digest [32]byte) ([]model.Approval, error)
}

// KillSwitch reports whether all actions for an organisation are halted (§7).
// The decision point also queries GlobalKillSwitch, which halts every
// organisation of the instance.
type KillSwitch interface {
	Engaged(ctx context.Context, orgID string) (bool, error)
}

// Resolver re-resolves targets itself; engine-supplied addresses are never
// trusted (§4.2).
type Resolver interface {
	Resolve(ctx context.Context, identifier string) ([]string, error)
}

type Clock interface {
	Now() time.Time
}
