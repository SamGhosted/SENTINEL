// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package trustgraph is the living trust graph (B39, axis D). It links what
// a client runs to where it comes from and who answers for it:
//
//	deployment → artifact (digest) → build (workflow identity) → source (commit)
//	artifact → SBOM (same digest)
//	deployment → service identity → certificate
//	every node → owner; deployment → data it handles; any node ← incidents
//
// For every deployment the graph walks the expected chain and reports each
// break (a missing link, a deployed digest that differs from the approved
// artifact, a build from an unapproved workflow, an expired certificate, an
// owner who left…). Comparing two snapshots yields the breaks that appeared
// and those that were repaired: the former are the alerts.
//
// The graph is built from facts the collectors already gather (inventory,
// certificates, SBOMs, CI metadata); it reads, it never changes a system.
// Node identifiers and attributes are data from the client's systems:
// bounded and validated, never trusted as instructions.
package trustgraph

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"time"
	"unicode/utf8"
)

// Kind is the type of a node.
type Kind string

// Node kinds.
const (
	Deployment  Kind = "deployment"
	Artifact    Kind = "artifact"
	Build       Kind = "build"
	Source      Kind = "source"
	SBOM        Kind = "sbom"
	Identity    Kind = "identity" // service identity (workload, CI job, account)
	Certificate Kind = "certificate"
	Owner       Kind = "owner"
	Data        Kind = "data"
	Incident    Kind = "incident"
)

var kinds = map[Kind]bool{Deployment: true, Artifact: true, Build: true, Source: true, SBOM: true,
	Identity: true, Certificate: true, Owner: true, Data: true, Incident: true}

// Rel is the type of an edge, always read "From Rel To".
type Rel string

// Edge relations.
const (
	Runs        Rel = "runs"         // deployment → artifact
	BuiltBy     Rel = "built_by"     // artifact → build
	BuiltFrom   Rel = "built_from"   // build → source
	DescribedBy Rel = "described_by" // artifact → sbom
	RunsAs      Rel = "runs_as"      // deployment → identity
	AuthBy      Rel = "auth_by"      // identity → certificate
	OwnedBy     Rel = "owned_by"     // any → owner
	Handles     Rel = "handles"      // deployment → data
	Concerns    Rel = "concerns"     // incident → any
)

var rels = map[Rel][2]Kind{
	Runs: {Deployment, Artifact}, BuiltBy: {Artifact, Build}, BuiltFrom: {Build, Source},
	DescribedBy: {Artifact, SBOM}, RunsAs: {Deployment, Identity}, AuthBy: {Identity, Certificate},
	Handles: {Deployment, Data},
}

// Node is one fact. Attrs carry what the checks read:
//
//	deployment: "digest" (sha256 of what actually runs)
//	artifact:   "digest", "approved" ("true" once released)
//	build:      "workflow" (CI workflow identity)
//	source:     "commit"
//	sbom:       "subject" (digest the SBOM describes)
//	certificate:"not_after" (RFC 3339), "revoked" ("true")
//	owner:      "active" ("false" once the person left)
//	data:       "classification"
//	incident:   "status" ("open" or "closed")
type Node struct {
	ID    string            `json:"id"`
	Kind  Kind              `json:"kind"`
	Attrs map[string]string `json:"attrs,omitempty"`
}

// Edge links two nodes.
type Edge struct {
	From string `json:"from"`
	Rel  Rel    `json:"rel"`
	To   string `json:"to"`
}

// Policy is what the client accepts.
type Policy struct {
	// Workflows lists the approved build workflow identities; empty: any.
	Workflows []string `json:"workflows,omitempty"`
	// CertWarn: a certificate expiring within it is a break (default 14 days).
	CertWarn time.Duration `json:"cert_warn,omitempty"`
	// NeedSBOM requires an SBOM for every deployed artifact.
	NeedSBOM bool `json:"need_sbom"`
}

// Limits on input size.
const (
	MaxNodes = 100000
	MaxEdges = 400000
	maxField = 256
	maxAttrs = 32
)

// Graph is a validated snapshot.
type Graph struct {
	nodes map[string]Node
	out   map[string][]Edge
	in    map[string][]Edge
}

func validText(s string) bool {
	if s == "" || len(s) > maxField || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

// New validates nodes and edges and builds the graph. Duplicate IDs,
// unknown kinds or relations, dangling or ill-typed edges are refused.
func New(nodes []Node, edges []Edge) (*Graph, error) {
	if len(nodes) > MaxNodes || len(edges) > MaxEdges {
		return nil, errors.New("trustgraph: graph too large")
	}
	g := &Graph{nodes: map[string]Node{}, out: map[string][]Edge{}, in: map[string][]Edge{}}
	for _, n := range nodes {
		if !validText(n.ID) || !kinds[n.Kind] || len(n.Attrs) > maxAttrs {
			return nil, fmt.Errorf("trustgraph: invalid node %q", n.ID)
		}
		for k, v := range n.Attrs {
			if !validText(k) || len(v) > maxField || !utf8.ValidString(v) {
				return nil, fmt.Errorf("trustgraph: node %q: invalid attribute", n.ID)
			}
		}
		if _, dup := g.nodes[n.ID]; dup {
			return nil, fmt.Errorf("trustgraph: duplicate node %q", n.ID)
		}
		g.nodes[n.ID] = n
	}
	for _, e := range edges {
		from, ok1 := g.nodes[e.From]
		to, ok2 := g.nodes[e.To]
		if !ok1 || !ok2 {
			return nil, fmt.Errorf("trustgraph: edge %s %s %s: unknown node", e.From, e.Rel, e.To)
		}
		switch e.Rel {
		case OwnedBy:
			if to.Kind != Owner {
				return nil, fmt.Errorf("trustgraph: %s owned_by a %s", e.From, to.Kind)
			}
		case Concerns:
			if from.Kind != Incident {
				return nil, fmt.Errorf("trustgraph: %s concerns from a %s", e.From, from.Kind)
			}
		default:
			want, ok := rels[e.Rel]
			if !ok || from.Kind != want[0] || to.Kind != want[1] {
				return nil, fmt.Errorf("trustgraph: edge %s %s %s: wrong relation or kinds", e.From, e.Rel, e.To)
			}
		}
		g.out[e.From] = append(g.out[e.From], e)
		g.in[e.To] = append(g.in[e.To], e)
	}
	return g, nil
}

// Parse reads a snapshot {"nodes": [...], "edges": [...]}.
func Parse(b []byte) (*Graph, error) {
	if len(b) > 64<<20 {
		return nil, errors.New("trustgraph: snapshot too large")
	}
	var s struct {
		Nodes []Node `json:"nodes"`
		Edges []Edge `json:"edges"`
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil {
		return nil, fmt.Errorf("trustgraph: %w", err)
	}
	return New(s.Nodes, s.Edges)
}

func (g *Graph) targets(id string, r Rel) []Node {
	var out []Node
	for _, e := range g.out[id] {
		if e.Rel == r {
			out = append(out, g.nodes[e.To])
		}
	}
	return out
}

// Break is one broken link in a deployment's chain.
type Break struct {
	Deployment string `json:"deployment"`
	Code       string `json:"code"`
	Node       string `json:"node"` // node where the chain breaks
	Detail     string `json:"detail"`
	Severity   string `json:"severity"` // high, medium, low
}

// Key identifies a break across snapshots.
func (b Break) Key() string { return b.Deployment + "|" + b.Code + "|" + b.Node }

// Break codes.
const (
	NoArtifact       = "no_artifact"
	DigestMismatch   = "digest_mismatch"
	NotApproved      = "artifact_not_approved"
	NoBuild          = "no_build"
	UnapprovedBuild  = "unapproved_workflow"
	NoSource         = "no_source"
	NoSBOM           = "no_sbom"
	SBOMMismatch     = "sbom_mismatch"
	NoIdentity       = "no_identity"
	CertExpiring     = "certificate_expiring"
	CertExpired      = "certificate_expired"
	CertRevoked      = "certificate_revoked"
	CertUnreadable   = "certificate_unreadable"
	NoOwner          = "no_owner"
	OwnerGone        = "owner_inactive"
	OpenIncident     = "open_incident"
	UnownedSensitive = "sensitive_data_without_owner"
)

func (g *Graph) owned(id string) (has, active bool) {
	for _, o := range g.targets(id, OwnedBy) {
		has = true
		if o.Attrs["active"] != "false" {
			active = true
		}
	}
	return has, active
}

// Check walks every deployment's chain at time now.
func (g *Graph) Check(p Policy, now time.Time) []Break {
	warn := p.CertWarn
	if warn <= 0 {
		warn = 14 * 24 * time.Hour
	}
	okWorkflow := map[string]bool{}
	for _, w := range p.Workflows {
		okWorkflow[w] = true
	}
	var out []Break
	for _, d := range g.sorted(Deployment) {
		add := func(code, node, sev, detail string) {
			out = append(out, Break{Deployment: d.ID, Code: code, Node: node, Severity: sev, Detail: detail})
		}
		g.checkOwner(d, add)
		for _, e := range g.in[d.ID] {
			if e.Rel == Concerns && g.nodes[e.From].Attrs["status"] != "closed" {
				add(OpenIncident, e.From, "high", "an open incident concerns this deployment")
			}
		}
		arts := g.targets(d.ID, Runs)
		if len(arts) == 0 {
			add(NoArtifact, d.ID, "high", "nothing links what runs to a known artifact")
		}
		for _, a := range arts {
			if d.Attrs["digest"] == "" || d.Attrs["digest"] != a.Attrs["digest"] {
				add(DigestMismatch, a.ID, "high", "the digest running differs from the artifact's")
			}
			if a.Attrs["approved"] != "true" {
				add(NotApproved, a.ID, "high", "the artifact running was never approved")
			}
			g.checkOwner(a, add)
			sboms := g.targets(a.ID, DescribedBy)
			if len(sboms) == 0 && p.NeedSBOM {
				add(NoSBOM, a.ID, "medium", "no SBOM describes this artifact")
			}
			for _, s := range sboms {
				if s.Attrs["subject"] != a.Attrs["digest"] {
					add(SBOMMismatch, s.ID, "medium", "the SBOM describes another digest")
				}
			}
			builds := g.targets(a.ID, BuiltBy)
			if len(builds) == 0 {
				add(NoBuild, a.ID, "high", "no build is known for this artifact")
			}
			for _, b := range builds {
				if len(okWorkflow) > 0 && !okWorkflow[b.Attrs["workflow"]] {
					add(UnapprovedBuild, b.ID, "high", "built by a workflow that is not approved")
				}
				srcs := g.targets(b.ID, BuiltFrom)
				if len(srcs) == 0 {
					add(NoSource, b.ID, "high", "the build is not tied to a source commit")
				}
				for _, s := range srcs {
					if s.Attrs["commit"] == "" {
						add(NoSource, s.ID, "high", "the source has no commit")
					}
					g.checkOwner(s, add)
				}
			}
		}
		ids := g.targets(d.ID, RunsAs)
		if len(ids) == 0 {
			add(NoIdentity, d.ID, "medium", "no service identity is known for this deployment")
		}
		for _, id := range ids {
			for _, c := range g.targets(id.ID, AuthBy) {
				g.checkCert(c, now, warn, add)
			}
		}
		for _, data := range g.targets(d.ID, Handles) {
			if cl := data.Attrs["classification"]; cl != "" && cl != "public" {
				if _, active := g.owned(data.ID); !active {
					add(UnownedSensitive, data.ID, "high", "sensitive data handled without an active owner")
				}
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key() < out[j].Key() })
	return dedupe(out)
}

func (g *Graph) checkOwner(n Node, add func(code, node, sev, detail string)) {
	has, active := g.owned(n.ID)
	switch {
	case !has:
		add(NoOwner, n.ID, "medium", fmt.Sprintf("no owner for this %s", n.Kind))
	case !active:
		add(OwnerGone, n.ID, "medium", fmt.Sprintf("the owner of this %s is no longer active", n.Kind))
	}
}

func (g *Graph) checkCert(c Node, now time.Time, warn time.Duration, add func(code, node, sev, detail string)) {
	if c.Attrs["revoked"] == "true" {
		add(CertRevoked, c.ID, "high", "the service certificate is revoked")
		return
	}
	na, err := time.Parse(time.RFC3339, c.Attrs["not_after"])
	switch {
	case err != nil:
		add(CertUnreadable, c.ID, "medium", "the certificate expiry date is unknown")
	case !now.Before(na):
		add(CertExpired, c.ID, "high", "the service certificate has expired")
	case na.Sub(now) < warn:
		add(CertExpiring, c.ID, "medium", "the service certificate expires soon")
	}
}

func (g *Graph) sorted(k Kind) []Node {
	var out []Node
	for _, n := range g.nodes {
		if n.Kind == k {
			out = append(out, n)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func dedupe(bs []Break) []Break {
	out := bs[:0]
	for i, b := range bs {
		if i > 0 && b.Key() == bs[i-1].Key() {
			continue
		}
		out = append(out, b)
	}
	return out
}

// Diff compares two checks: appeared are the alerts, repaired the closures.
func Diff(prev, cur []Break) (appeared, repaired []Break) {
	before, now := map[string]bool{}, map[string]bool{}
	for _, b := range prev {
		before[b.Key()] = true
	}
	for _, b := range cur {
		now[b.Key()] = true
		if !before[b.Key()] {
			appeared = append(appeared, b)
		}
	}
	for _, b := range prev {
		if !now[b.Key()] {
			repaired = append(repaired, b)
		}
	}
	return appeared, repaired
}
