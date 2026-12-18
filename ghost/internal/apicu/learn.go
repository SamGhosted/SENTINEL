// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package apicu

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"
)

// Traffic learning (E6): the gateway's flows, observed during a learning
// period, become proposed rules that the administrator validates; nothing
// learned is enforced by itself.

// Flow is one observed flow (from the flow records of E4, or the gateway's
// own connection log).
type Flow struct {
	Time  time.Time `json:"time"`
	Src   string    `json:"src"`
	Dst   string    `json:"dst"`
	Proto string    `json:"proto"`
	Port  uint16    `json:"port"`
	Bytes int64     `json:"bytes"`
}

// Proposal is a learned rule waiting for validation.
type Proposal struct {
	Rule    GatewayRule `json:"rule"`
	Flows   int         `json:"flows"`
	Sources int         `json:"sources"`
	First   time.Time   `json:"first"`
	Last    time.Time   `json:"last"`
}

func zoneOf(g Gateway, addr string) string {
	a, err := netip.ParseAddr(addr)
	if err != nil {
		return ""
	}
	for _, z := range g.Zones {
		ps, _ := parseAddrs(z.Ranges)
		for _, p := range ps {
			if p.Contains(a) {
				return z.Name
			}
		}
	}
	return ""
}

// LearnFlows proposes one accept rule per zone pair, protocol and port seen at
// least min times, skipping what the plan already allows.
func LearnFlows(g Gateway, flows []Flow, min int) []Proposal {
	if min <= 0 {
		min = 3
	}
	type key struct {
		from, to, proto string
		port            uint16
	}
	type agg struct {
		n           int
		srcs        map[string]bool
		first, last time.Time
	}
	m := map[key]*agg{}
	for _, f := range flows {
		from, to := zoneOf(g, f.Src), zoneOf(g, f.Dst)
		if from == "" || to == "" || from == to {
			continue
		}
		k := key{from, to, strings.ToLower(f.Proto), f.Port}
		a := m[k]
		if a == nil {
			a = &agg{srcs: map[string]bool{}, first: f.Time}
			m[k] = a
		}
		a.n++
		a.srcs[f.Src] = true
		if f.Time.Before(a.first) {
			a.first = f.Time
		}
		if f.Time.After(a.last) {
			a.last = f.Time
		}
	}
	allowed := func(k key) bool {
		for _, r := range g.Rules {
			if r.Action != "accept" || r.From != k.from || r.To != k.to {
				continue
			}
			if r.Proto == "any" || r.Proto == k.proto && (len(r.Ports) == 0 || containsPort(r.Ports, k.port)) {
				return true
			}
		}
		return false
	}
	var out []Proposal
	for k, a := range m {
		if a.n < min || allowed(k) || (k.proto != "tcp" && k.proto != "udp") {
			continue
		}
		id := fmt.Sprintf("appris-%s-%s-%s-%d", k.from, k.to, k.proto, k.port)
		out = append(out, Proposal{Rule: GatewayRule{ID: id, From: k.from, To: k.to, Proto: k.proto, Ports: []uint16{k.port}, Action: "accept", Basis: BasisLearned,
			Explain: fmt.Sprintf("%d flux de %d machine(s) de la zone %s vers %s port %d/%s observés du %s au %s", a.n, len(a.srcs), k.from, k.to, k.port, k.proto,
				a.first.Format("2006-01-02"), a.last.Format("2006-01-02"))}, Flows: a.n, Sources: len(a.srcs), First: a.first, Last: a.last})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Flows > out[j].Flows })
	return out
}

func containsPort(ps []uint16, p uint16) bool {
	for _, x := range ps {
		if x == p {
			return true
		}
	}
	return false
}

// StandardRules are the recommended rules between a workstation zone and
// a server zone (ANSSI cloisonnement): each says what it rests on.
func StandardRules(workstations, servers, admin string, mailServers []string) []GatewayRule {
	rs := []GatewayRule{
		{ID: "std-web", From: workstations, To: servers, Proto: "tcp", Ports: []uint16{80, 443}, Action: "accept", Basis: BasisStandard,
			Explain: "accès des postes aux applications web des serveurs"},
		{ID: "std-rdp-direct", From: workstations, To: servers, Proto: "tcp", Ports: []uint16{3389}, Action: "drop", Basis: BasisStandard,
			Explain: "bureau à distance direct refusé : passer par la passerelle RDP de la zone d'administration, avec double authentification"},
		{ID: "std-smb", From: workstations, To: servers, Proto: "tcp", Ports: []uint16{445}, Action: "accept", Basis: BasisStandard,
			Explain: "partages de fichiers des serveurs (SMB, signature exigée côté serveur)"},
		{ID: "std-db-direct", From: workstations, To: servers, Proto: "tcp", Ports: []uint16{1433, 3306, 5432, 1521, 27017}, Action: "drop", Basis: BasisStandard,
			Explain: "bases de données non joignables depuis les postes : seuls les serveurs d'application y accèdent"},
	}
	if admin != "" {
		rs = append(rs,
			GatewayRule{ID: "std-admin-ssh", From: admin, To: servers, Proto: "tcp", Ports: []uint16{22}, Action: "accept", Basis: BasisStandard,
				Explain: "administration par SSH depuis la seule zone d'administration (ANSSI, administration sécurisée)"},
			GatewayRule{ID: "std-admin-rdp", From: admin, To: servers, Proto: "tcp", Ports: []uint16{3389}, Action: "accept", Basis: BasisStandard,
				Explain: "bureau à distance depuis la zone d'administration (passerelle RDP avec double authentification)"})
	}
	if len(mailServers) > 0 {
		rs = append(rs, GatewayRule{ID: "std-smtp-out", From: servers, To: workstations, Proto: "tcp", Ports: []uint16{25}, Sources: mailServers, Action: "accept", Basis: BasisStandard,
			Explain: "envoi SMTP réservé aux serveurs de messagerie déclarés (limite les envois d'une machine compromise)"})
	}
	return rs
}
