// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package idacquire

import (
	"errors"
	"fmt"

	"github.com/SamGhosted/SENTINEL/ghost/internal/idgraph"
)

// KubeFormat identifies the container service-account inventory format.
const KubeFormat = "ghost.idacquire.k8s.v1"

type kubeServiceAccount struct {
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
	Entry     bool   `json:"entry,omitempty"`
}

type kubeBinding struct {
	Subject string `json:"subject"` // "namespace/name" of a service account
	Role    string `json:"role"`
}

type kubeInventory struct {
	Format          string               `json:"format"`
	ServiceAccounts []kubeServiceAccount `json:"service_accounts"`
	Roles           []cloudRole          `json:"roles"`
	Assets          []adAsset            `json:"assets"`
	Bindings        []kubeBinding        `json:"bindings"`
	RoleGrants      []cloudGrant         `json:"role_grants"`
}

// NormalizeKube turns a service-account inventory into an idgraph.Export:
// bindings become has_role, role grants become controls (or the declared kind)
// toward an asset. A service account is identified as "namespace/name".
func NormalizeKube(data []byte) (idgraph.Export, error) {
	var in kubeInventory
	if err := decodeStrict(data, &in); err != nil {
		return idgraph.Export{}, err
	}
	if in.Format != KubeFormat {
		return idgraph.Export{}, fmt.Errorf("idacquire: unexpected format %q", clip(in.Format))
	}
	if err := checkSizes(len(in.ServiceAccounts)+len(in.Roles)+len(in.Assets), len(in.Bindings)+len(in.RoleGrants)); err != nil {
		return idgraph.Export{}, err
	}
	b := newBuilder()
	for _, sa := range in.ServiceAccounts {
		if sa.Namespace == "" || sa.Name == "" {
			return idgraph.Export{}, errors.New("idacquire: service account needs a namespace and a name")
		}
		if err := b.principal(sa.Namespace+"/"+sa.Name, "", cService, sa.Entry); err != nil {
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
	for _, bd := range in.Bindings {
		if err := b.edge(bd.Subject, bd.Role, "has_role", cService, cRole); err != nil {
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
	return b.export()
}
