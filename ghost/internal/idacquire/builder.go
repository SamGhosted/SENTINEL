// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package idacquire

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/SamGhosted/SENTINEL/ghost/internal/idgraph"
)

// Ceilings applied to every input before and while it is normalised. idgraph
// enforces its own (larger or equal) limits again on the result.
const (
	maxInputBytes = 16 << 20
	maxEntities   = 50000  // principals + roles + assets in one inventory
	maxRelations  = 200000 // memberships, assignments, grants, controls…
	maxExtIDBytes = 150    // leaves room for the 2-byte prefix under idgraph's limit
	maxNameBytes  = 200
	maxKindBytes  = 40
)

type class uint8

const (
	cUser class = 1 << iota
	cGroup
	cService
	cRole
	cAsset

	anyPrincipal = cUser | cGroup | cService
	anyNode      = anyPrincipal | cRole | cAsset
)

type node struct {
	id    string
	class class
}

// builder accumulates one inventory's nodes and relations, resolving external
// identifiers to internal ones and rejecting anything inconsistent.
type builder struct {
	nodes      map[string]node // lower-cased external id -> node
	principals []idgraph.Principal
	assets     []idgraph.Asset
	edges      []idgraph.Edge
}

func newBuilder() *builder { return &builder{nodes: map[string]node{}} }

func decodeStrict(data []byte, v any) error {
	if len(data) == 0 || len(data) > maxInputBytes {
		return errors.New("idacquire: inventory is empty or too large")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("idacquire: cannot parse inventory: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("idacquire: trailing data after inventory")
	}
	return nil
}

func checkSizes(entities, relations int) error {
	if entities > maxEntities {
		return fmt.Errorf("idacquire: more than %d entities", maxEntities)
	}
	if relations > maxRelations {
		return fmt.Errorf("idacquire: more than %d relations", maxRelations)
	}
	return nil
}

func printable(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

func validExt(s string) bool {
	return s != "" && len(s) <= maxExtIDBytes && printable(s) && s == strings.TrimSpace(s)
}

func validName(s string) bool { return len(s) <= maxNameBytes && printable(s) }

func validKind(s string) bool {
	if s == "" || len(s) > maxKindBytes {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

func (b *builder) declare(ext, name string, c class, prefix string) (string, string, error) {
	if !validExt(ext) {
		return "", "", fmt.Errorf("idacquire: invalid identifier %q", clip(ext))
	}
	if !validName(name) {
		return "", "", fmt.Errorf("idacquire: invalid name for %q", clip(ext))
	}
	key := strings.ToLower(ext)
	if _, dup := b.nodes[key]; dup {
		return "", "", fmt.Errorf("idacquire: duplicate identifier %q", clip(ext))
	}
	id := prefix + key
	b.nodes[key] = node{id: id, class: c}
	if name == "" {
		name = ext
	}
	return id, name, nil
}

func (b *builder) principal(ext, name string, c class, entry bool) error {
	prefix, kind := "u:", "user"
	switch c {
	case cGroup:
		prefix, kind = "g:", "group"
	case cService:
		kind = "service"
	}
	id, label, err := b.declare(ext, name, c, prefix)
	if err != nil {
		return err
	}
	b.principals = append(b.principals, idgraph.Principal{ID: id, Kind: kind, Label: label, Entry: entry})
	return nil
}

func (b *builder) role(ext, name string) error {
	id, label, err := b.declare(ext, name, cRole, "r:")
	if err != nil {
		return err
	}
	b.principals = append(b.principals, idgraph.Principal{ID: id, Kind: "role", Label: label})
	return nil
}

func (b *builder) asset(ext, name string, critical bool) error {
	id, label, err := b.declare(ext, name, cAsset, "a:")
	if err != nil {
		return err
	}
	b.assets = append(b.assets, idgraph.Asset{ID: id, Label: label, Critical: critical})
	return nil
}

// edge adds a relation, checking both ends exist and are of an allowed class.
func (b *builder) edge(from, to, kind string, fromOK, toOK class) error {
	if !validKind(kind) {
		return fmt.Errorf("idacquire: invalid relation kind %q", clip(kind))
	}
	f, ok := b.nodes[strings.ToLower(from)]
	if !ok {
		return fmt.Errorf("idacquire: relation from unknown identifier %q", clip(from))
	}
	t, ok := b.nodes[strings.ToLower(to)]
	if !ok {
		return fmt.Errorf("idacquire: relation to unknown identifier %q", clip(to))
	}
	if f.class&fromOK == 0 || t.class&toOK == 0 {
		return fmt.Errorf("idacquire: %q relation between incompatible nodes (%q -> %q)", kind, clip(from), clip(to))
	}
	if f.id == t.id {
		return fmt.Errorf("idacquire: self relation on %q", clip(from))
	}
	b.edges = append(b.edges, idgraph.Edge{From: f.id, To: t.id, Kind: kind})
	return nil
}

func (b *builder) export() (idgraph.Export, error) {
	return finish(idgraph.Export{
		Format:     idgraph.ExportFormat,
		Principals: b.principals,
		Assets:     b.assets,
		Edges:      b.edges,
	})
}

// finish sorts, removes identical repeated relations, and re-validates the
// result with idgraph.ParseExport, so what is returned always parses.
func finish(exp idgraph.Export) (idgraph.Export, error) {
	if exp.Principals == nil {
		exp.Principals = []idgraph.Principal{}
	}
	if exp.Assets == nil {
		exp.Assets = []idgraph.Asset{}
	}
	sort.Slice(exp.Principals, func(i, j int) bool { return exp.Principals[i].ID < exp.Principals[j].ID })
	sort.Slice(exp.Assets, func(i, j int) bool { return exp.Assets[i].ID < exp.Assets[j].ID })
	sort.Slice(exp.Edges, func(i, j int) bool {
		a, c := exp.Edges[i], exp.Edges[j]
		if a.From != c.From {
			return a.From < c.From
		}
		if a.To != c.To {
			return a.To < c.To
		}
		return a.Kind < c.Kind
	})
	uniq := exp.Edges[:0]
	for i, e := range exp.Edges {
		if i > 0 && e == uniq[len(uniq)-1] {
			continue
		}
		uniq = append(uniq, e)
	}
	exp.Edges = uniq
	if exp.Edges == nil {
		exp.Edges = []idgraph.Edge{}
	}
	raw, err := json.Marshal(exp)
	if err != nil {
		return idgraph.Export{}, fmt.Errorf("idacquire: %w", err)
	}
	return idgraph.ParseExport(raw)
}

func clip(s string) string {
	if len(s) > 40 {
		return s[:40] + "…"
	}
	return s
}
