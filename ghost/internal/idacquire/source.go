// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package idacquire

import (
	"context"
	"errors"
	"fmt"

	"github.com/SamGhosted/SENTINEL/ghost/internal/idgraph"
)

// Source is the contract of an identity inventory: something that yields an
// idgraph.Export. The offline sources below read bytes the client supplied. A
// future live collector (a read-only account provided by the client, run under
// GHOST's guarded path) implements the same interface; this package itself
// never reaches a network, a directory or a tenant.
type Source interface {
	// Name identifies the source in errors and logs.
	Name() string
	// Collect returns a validated, deterministic export. It must be read-only.
	Collect(ctx context.Context) (idgraph.Export, error)
}

// ADSource normalises an Active Directory style inventory.
type ADSource struct{ Data []byte }

// CloudSource normalises an Entra ID / cloud IAM style inventory.
type CloudSource struct{ Data []byte }

// KubeSource normalises a container service-account inventory.
type KubeSource struct{ Data []byte }

func (ADSource) Name() string    { return "ad" }
func (CloudSource) Name() string { return "cloud" }
func (KubeSource) Name() string  { return "k8s" }

func (s ADSource) Collect(ctx context.Context) (idgraph.Export, error) {
	if err := ctx.Err(); err != nil {
		return idgraph.Export{}, err
	}
	return NormalizeAD(s.Data)
}

func (s CloudSource) Collect(ctx context.Context) (idgraph.Export, error) {
	if err := ctx.Err(); err != nil {
		return idgraph.Export{}, err
	}
	return NormalizeCloud(s.Data)
}

func (s KubeSource) Collect(ctx context.Context) (idgraph.Export, error) {
	if err := ctx.Err(); err != nil {
		return idgraph.Export{}, err
	}
	return NormalizeKube(s.Data)
}

// Combine merges several sources into one export. Sources must use disjoint
// identifiers: an identifier present in two sources is refused (fail closed)
// rather than guessed to be the same identity. Relations never cross sources.
func Combine(ctx context.Context, sources ...Source) (idgraph.Export, error) {
	if len(sources) == 0 {
		return idgraph.Export{}, errors.New("idacquire: no source")
	}
	out := idgraph.Export{Format: idgraph.ExportFormat}
	for _, s := range sources {
		exp, err := s.Collect(ctx)
		if err != nil {
			return idgraph.Export{}, fmt.Errorf("idacquire: source %s: %w", s.Name(), err)
		}
		out.Principals = append(out.Principals, exp.Principals...)
		out.Assets = append(out.Assets, exp.Assets...)
		out.Edges = append(out.Edges, exp.Edges...)
	}
	return finish(out)
}
