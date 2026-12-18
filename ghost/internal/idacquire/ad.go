// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package idacquire

import (
	"fmt"

	"github.com/SamGhosted/SENTINEL/ghost/internal/idgraph"
)

// ADFormat identifies the directory inventory format.
const ADFormat = "ghost.idacquire.ad.v1"

type adEntry struct {
	ID    string `json:"id"` // SID or distinguished name, as exported
	Name  string `json:"name,omitempty"`
	Entry bool   `json:"entry,omitempty"`
}

type adAsset struct {
	ID       string `json:"id"`
	Name     string `json:"name,omitempty"`
	Critical bool   `json:"critical,omitempty"`
}

type adMembership struct {
	Member string `json:"member"`
	Group  string `json:"group"`
}

// adControl is a declared control relation (for example can_reset_password,
// owns, write_dacl): holding From gives a step toward To.
type adControl struct {
	From  string `json:"from"`
	To    string `json:"to"`
	Right string `json:"right"`
}

type adInventory struct {
	Format      string         `json:"format"`
	Users       []adEntry      `json:"users"`
	Groups      []adEntry      `json:"groups"`
	Assets      []adAsset      `json:"assets"`
	Memberships []adMembership `json:"memberships"`
	Controls    []adControl    `json:"controls"`
}

// NormalizeAD turns a directory inventory into an idgraph.Export. Memberships
// become member_of relations (member: user or group; group: a group); controls
// become relations named after the declared right, from a user or group to any
// node.
func NormalizeAD(data []byte) (idgraph.Export, error) {
	var in adInventory
	if err := decodeStrict(data, &in); err != nil {
		return idgraph.Export{}, err
	}
	if in.Format != ADFormat {
		return idgraph.Export{}, fmt.Errorf("idacquire: unexpected format %q", clip(in.Format))
	}
	if err := checkSizes(len(in.Users)+len(in.Groups)+len(in.Assets), len(in.Memberships)+len(in.Controls)); err != nil {
		return idgraph.Export{}, err
	}
	b := newBuilder()
	for _, u := range in.Users {
		if err := b.principal(u.ID, u.Name, cUser, u.Entry); err != nil {
			return idgraph.Export{}, err
		}
	}
	for _, g := range in.Groups {
		if err := b.principal(g.ID, g.Name, cGroup, g.Entry); err != nil {
			return idgraph.Export{}, err
		}
	}
	for _, a := range in.Assets {
		if err := b.asset(a.ID, a.Name, a.Critical); err != nil {
			return idgraph.Export{}, err
		}
	}
	for _, m := range in.Memberships {
		if err := b.edge(m.Member, m.Group, "member_of", cUser|cGroup, cGroup); err != nil {
			return idgraph.Export{}, err
		}
	}
	for _, c := range in.Controls {
		if err := b.edge(c.From, c.To, c.Right, cUser|cGroup, anyNode); err != nil {
			return idgraph.Export{}, err
		}
	}
	return b.export()
}
