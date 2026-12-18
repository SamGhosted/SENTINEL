// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package trustgraph

import (
	"sort"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/supply"
	"github.com/SamGhosted/SENTINEL/ghost/internal/trust"
)

// Feeding the graph from GHOST's own records (B39 with B29 and B31): the
// signed provenance gives artifacts, builds and sources; the deployed
// fingerprints give deployments; the certificate book gives certificates
// and their owners. Facts GHOST cannot observe (data handled, incidents,
// service identities) still come from the client's export and are merged.

// Running is one thing running, as observed.
type Running struct {
	ID       string // e.g. "prod/app"
	Name     string // artifact name it runs (matches the provenance subject)
	Digest   string // SHA-256 of what runs
	Identity string // service identity it runs as (optional)
	Cert     string // certificate fingerprint the identity authenticates with (optional)
	Owner    string // owner (optional)
}

// Sources are the records the graph is fed from.
type Sources struct {
	Approved    []supply.Artifact
	Deployments []Running
	Certs       *trust.Book
	// Extra nodes and edges (the client's export), merged as given.
	Nodes []Node
	Edges []Edge
}

// Feed builds the nodes and edges of the sources.
func Feed(s Sources) ([]Node, []Edge) {
	nodes := map[string]Node{}
	var edges []Edge
	add := func(n Node) {
		if old, ok := nodes[n.ID]; ok {
			for k, v := range n.Attrs {
				if old.Attrs == nil {
					old.Attrs = map[string]string{}
				}
				old.Attrs[k] = v
			}
			nodes[n.ID] = old
			return
		}
		nodes[n.ID] = n
	}
	link := func(from string, r Rel, to string) { edges = append(edges, Edge{From: from, Rel: r, To: to}) }
	byName := map[string]string{}
	for _, a := range s.Approved {
		aid := "artifact:" + a.Name + "@" + a.SHA256[:12]
		byName[a.Name] = aid
		add(Node{ID: aid, Kind: Artifact, Attrs: map[string]string{"digest": a.SHA256, "approved": "true"}})
		if a.Builder != "" {
			bid := "build:" + a.Builder
			add(Node{ID: bid, Kind: Build, Attrs: map[string]string{"workflow": a.Builder}})
			link(aid, BuiltBy, bid)
			if a.Source != "" {
				sid := "source:" + a.Source
				commit := ""
				if i := lastAt(a.Source); i >= 0 {
					commit = a.Source[i+1:]
				}
				add(Node{ID: sid, Kind: Source, Attrs: map[string]string{"commit": commit}})
				link(bid, BuiltFrom, sid)
			}
		}
	}
	if s.Certs != nil {
		for fp, c := range s.Certs.Certs {
			cid := "cert:" + fp[:16]
			add(Node{ID: cid, Kind: Certificate, Attrs: map[string]string{"not_after": c.NotAfter.UTC().Format(time.RFC3339)}})
			if c.Owner != "" {
				add(Node{ID: "owner:" + c.Owner, Kind: Owner, Attrs: map[string]string{"active": "true"}})
				link(cid, OwnedBy, "owner:"+c.Owner)
			}
		}
	}
	for _, d := range s.Deployments {
		did := "deployment:" + d.ID
		add(Node{ID: did, Kind: Deployment, Attrs: map[string]string{"digest": d.Digest}})
		aid, ok := byName[d.Name]
		if !ok {
			aid = "artifact:" + d.Name + "@unapproved"
			add(Node{ID: aid, Kind: Artifact, Attrs: map[string]string{"digest": "", "approved": "false"}})
		}
		link(did, Runs, aid)
		if d.Owner != "" {
			add(Node{ID: "owner:" + d.Owner, Kind: Owner, Attrs: map[string]string{"active": "true"}})
			link(did, OwnedBy, "owner:"+d.Owner)
			link(aid, OwnedBy, "owner:"+d.Owner)
		}
		if d.Identity != "" {
			iid := "identity:" + d.Identity
			add(Node{ID: iid, Kind: Identity})
			link(did, RunsAs, iid)
			if d.Cert != "" && len(d.Cert) >= 16 {
				cid := "cert:" + d.Cert[:16]
				if _, ok := nodes[cid]; !ok {
					add(Node{ID: cid, Kind: Certificate})
				}
				link(iid, AuthBy, cid)
			}
		}
	}
	for _, n := range s.Nodes {
		add(n)
	}
	edges = append(edges, s.Edges...)
	out := make([]Node, 0, len(nodes))
	for _, n := range nodes {
		out = append(out, n)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, dedupeEdges(edges)
}

func lastAt(s string) int {
	for i := len(s) - 1; i >= 0; i-- {
		if s[i] == '@' {
			return i
		}
	}
	return -1
}

func dedupeEdges(es []Edge) []Edge {
	seen := map[Edge]bool{}
	out := es[:0]
	for _, e := range es {
		if !seen[e] {
			seen[e] = true
			out = append(out, e)
		}
	}
	return out
}
