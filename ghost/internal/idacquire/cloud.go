// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package idacquire

import (
	"fmt"

	"github.com/SamGhosted/SENTINEL/ghost/internal/idgraph"
)

// CloudFormat identifies the cloud IAM inventory format.
const CloudFormat = "ghost.idacquire.cloud.v1"

type cloudPrincipal struct {
	ID    string `json:"id"`
	Kind  string `json:"kind"` // user, group or service
	Name  string `json:"name,omitempty"`
	Entry bool   `json:"entry,omitempty"`
}

type cloudRole struct {
	ID   string `json:"id"`
	Name string `json:"name,omitempty"`
}

type cloudAssignment struct {
	Principal string `json:"principal"`
	Role      string `json:"role"`
}

type cloudGrant struct {
	Role  string `json:"role"`
	Asset string `json:"asset"`
	Kind  string `json:"kind,omitempty"` // defaults to "controls"
}

type cloudAssumption struct {
	Role      string `json:"role"`
	CanAssume string `json:"can_assume"`
}

type cloudInventory struct {
	Format          string            `json:"format"`
	Principals      []cloudPrincipal  `json:"principals"`
	Roles           []cloudRole       `json:"roles"`
	Assets          []adAsset         `json:"assets"`
	Memberships     []adMembership    `json:"memberships"`
	Assignments     []cloudAssignment `json:"assignments"`
	RoleGrants      []cloudGrant      `json:"role_grants"`
	RoleAssumptions []cloudAssumption `json:"role_assumptions"`
}

var cloudKinds = map[string]class{"user": cUser, "group": cGroup, "service": cService}

// NormalizeCloud turns a cloud IAM inventory into an idgraph.Export:
// assignments become has_role, role grants become controls (or the declared
// kind) toward an asset, role assumptions become can_assume.
func NormalizeCloud(data []byte) (idgraph.Export, error) {
	var in cloudInventory
	if err := decodeStrict(data, &in); err != nil {
		return idgraph.Export{}, err
	}
	if in.Format != CloudFormat {
		return idgraph.Export{}, fmt.Errorf("idacquire: unexpected format %q", clip(in.Format))
	}
	if err := checkSizes(len(in.Principals)+len(in.Roles)+len(in.Assets),
		len(in.Memberships)+len(in.Assignments)+len(in.RoleGrants)+len(in.RoleAssumptions)); err != nil {
		return idgraph.Export{}, err
	}
	b := newBuilder()
	for _, p := range in.Principals {
		c, ok := cloudKinds[p.Kind]
		if !ok {
			return idgraph.Export{}, fmt.Errorf("idacquire: principal %q has unknown kind %q", clip(p.ID), clip(p.Kind))
		}
		if err := b.principal(p.ID, p.Name, c, p.Entry); err != nil {
			return idgraph.Export{}, err
		}
	}
	for _, r := range in.Roles {
		if err := b.role(r.ID, r.Name); err != nil {
			return idgraph.Export{}, err
		}
	}
	for _, a := range in.Assets {
		if err := b.asset(a.ID, a.Name, a.Critical); err != nil {
			return idgraph.Export{}, err
		}
	}
	for _, m := range in.Memberships {
		if err := b.edge(m.Member, m.Group, "member_of", anyPrincipal, cGroup); err != nil {
			return idgraph.Export{}, err
		}
	}
	for _, a := range in.Assignments {
		if err := b.edge(a.Principal, a.Role, "has_role", anyPrincipal, cRole); err != nil {
			return idgraph.Export{}, err
		}
	}
	for _, g := range in.RoleGrants {
		kind := g.Kind
		if kind == "" {
			kind = "controls"
		}
		if err := b.edge(g.Role, g.Asset, kind, cRole, cAsset); err != nil {
			return idgraph.Export{}, err
		}
	}
	for _, a := range in.RoleAssumptions {
		if err := b.edge(a.Role, a.CanAssume, "can_assume", cRole, cRole); err != nil {
			return idgraph.Export{}, err
		}
	}
	return b.export()
}
