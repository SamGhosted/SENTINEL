// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package ctl

import (
	"context"
	"sort"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
)

// OpAssetsOwned lists the assets whose ownership proof is valid now (E13:
// the Internet surface is watched only for them). Read only.
const OpAssetsOwned = "assets.owned"

// OwnedAsset is one proven asset.
type OwnedAsset struct {
	ID         string          `json:"id"`
	Org        string          `json:"org"`
	Kind       model.AssetKind `json:"kind"`
	Identifier string          `json:"identifier"`
	Method     string          `json:"proof_method"`
	Expires    time.Time       `json:"proof_expires"`
}

func (s *Server) assetsOwned(ctx context.Context) (any, error) {
	now := s.clock.Now()
	out := []OwnedAsset{}
	for _, a := range s.app.Stores.Assets() {
		ps, err := s.app.Stores.Proofs(ctx, a.ID)
		if err != nil {
			continue
		}
		for _, p := range ps {
			if p.ValidAt(now) {
				out = append(out, OwnedAsset{ID: a.ID, Org: a.OrgID, Kind: a.Kind, Identifier: a.Identifier, Method: string(p.Method), Expires: p.ExpiresAt})
				break
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}
