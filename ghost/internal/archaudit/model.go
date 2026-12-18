// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package archaudit audits a network architecture (evolution E22): a model
// of zones, assets, links and flows, built from the network map (ghostd
// assess) and the observed flows (E4), corrected by the auditor; automatic
// checks (segmentation, unjustified flows, single points of failure,
// backups, logging and detection per zone, encryption of sensitive flows,
// exposed administration, defence in depth); a generated diagram (SVG)
// and a report with the gaps, the risks (confidentiality, integrity,
// availability) and a target plan, against the ANSSI recommendations and
// ISO/IEC 27001 controls 8.20 to 8.22.
//
// Read only: it reads files GHOST already produced or the auditor wrote.
package archaudit

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strings"

	"github.com/SamGhosted/SENTINEL/ghost/internal/netmap"
)

// Format identifies a model file.
const Format = "ghost.architecture.v1"

// Zone kinds.
const (
	ZoneInternet     = "internet"
	ZoneDMZ          = "dmz"
	ZoneServers      = "servers"
	ZoneWorkstations = "workstations"
	ZoneAdmin        = "admin"
	ZoneGuest        = "guest"
	ZoneIndustrial   = "industrial"
	ZoneFlat         = "flat" // everything in one network (what a map gives without zones)
)

var zoneKinds = map[string]bool{ZoneInternet: true, ZoneDMZ: true, ZoneServers: true, ZoneWorkstations: true, ZoneAdmin: true,
	ZoneGuest: true, ZoneIndustrial: true, ZoneFlat: true}

// Security functions an asset provides.
var functionNames = map[string]bool{"firewall": true, "backup": true, "encryption": true, "authentication": true, "logging": true, "detection": true}

// Zone is one network zone.
type Zone struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Kind     string   `json:"kind"`
	Networks []string `json:"networks,omitempty"` // CIDR
}

// Asset is one equipment.
type Asset struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	Zone      string   `json:"zone"`
	Kind      string   `json:"kind"` // firewall, router, switch, server, database, domain-controller, workstation, backup, siem, hypervisor, other
	Addresses []string `json:"addresses,omitempty"`
	Ports     []int    `json:"ports,omitempty"` // services open
	Critical  bool     `json:"critical,omitempty"`
	Functions []string `json:"functions,omitempty"` // firewall, backup, encryption, authentication, logging, detection
}

// Link joins two zones, through an equipment that filters or not.
type Link struct {
	A         string `json:"a"`
	B         string `json:"b"`
	Via       string `json:"via,omitempty"` // asset ID (firewall, router)
	Filtering bool   `json:"filtering"`
	// Redundant: two equipments (or links) in parallel.
	Redundant bool `json:"redundant,omitempty"`
}

// Flow is a communication between zones (or assets).
type Flow struct {
	From      string `json:"from"` // zone ID, or asset ID
	To        string `json:"to"`
	Port      int    `json:"port"`
	Protocol  string `json:"protocol,omitempty"`
	Encrypted *bool  `json:"encrypted,omitempty"`
	// Justified: declared in a filtering rule or by the auditor; an
	// observed flow without justification is a gap.
	Justified bool   `json:"justified"`
	Source    string `json:"source"` // config, observed, declared
}

// Answer is one answer of the interview and site visit grid.
type Answer struct {
	Question string   `json:"question"`
	Answer   string   `json:"answer"` // yes, partial, no
	Comment  string   `json:"comment,omitempty"`
	Evidence []string `json:"evidence,omitempty"` // documents, photos (names or digests)
}

// Model is the architecture.
type Model struct {
	Format    string   `json:"format"`
	Org       string   `json:"org"`
	Zones     []Zone   `json:"zones"`
	Assets    []Asset  `json:"assets"`
	Links     []Link   `json:"links"`
	Flows     []Flow   `json:"flows"`
	Interview []Answer `json:"interview,omitempty"`
}

var idRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// Bounds.
const (
	MaxZones  = 64
	MaxAssets = 5000
	MaxFlows  = 20000
)

// Check validates a model.
func (m Model) Check() error {
	if m.Format != Format {
		return errors.New("archaudit: not a " + Format + " model")
	}
	if len(m.Zones) == 0 || len(m.Zones) > MaxZones || len(m.Assets) > MaxAssets || len(m.Flows) > MaxFlows || len(m.Links) > 1000 {
		return errors.New("archaudit: 1 to 64 zones, at most 5000 assets and 20000 flows")
	}
	zones, assets := map[string]bool{}, map[string]bool{}
	for _, z := range m.Zones {
		if !idRE.MatchString(z.ID) || zones[z.ID] || !zoneKinds[z.Kind] {
			return fmt.Errorf("archaudit: invalid or repeated zone %q (kind %q)", z.ID, z.Kind)
		}
		for _, n := range z.Networks {
			if _, err := netip.ParsePrefix(n); err != nil {
				return fmt.Errorf("archaudit: zone %s: invalid network %q", z.ID, n)
			}
		}
		zones[z.ID] = true
	}
	for _, a := range m.Assets {
		if !idRE.MatchString(a.ID) || assets[a.ID] || zones[a.ID] || !zones[a.Zone] {
			return fmt.Errorf("archaudit: invalid or repeated asset %q, or unknown zone %q", a.ID, a.Zone)
		}
		for _, f := range a.Functions {
			if !functionNames[f] {
				return fmt.Errorf("archaudit: asset %s: unknown function %q", a.ID, f)
			}
		}
		assets[a.ID] = true
	}
	for _, l := range m.Links {
		if !zones[l.A] || !zones[l.B] || l.A == l.B || (l.Via != "" && !assets[l.Via]) {
			return fmt.Errorf("archaudit: invalid link %s-%s", l.A, l.B)
		}
	}
	for _, f := range m.Flows {
		if (!zones[f.From] && !assets[f.From]) || (!zones[f.To] && !assets[f.To]) || f.Port < 0 || f.Port > 65535 {
			return fmt.Errorf("archaudit: invalid flow %s -> %s", f.From, f.To)
		}
	}
	return nil
}

// Parse reads and checks a model.
func Parse(raw []byte) (Model, error) {
	var m Model
	if err := json.Unmarshal(raw, &m); err != nil {
		return Model{}, fmt.Errorf("archaudit: model: %w", err)
	}
	return m, m.Check()
}

// kindOf maps a map device type to an asset kind.
func kindOf(d netmap.Device) string {
	t := strings.ToLower(d.Type)
	switch {
	case strings.Contains(t, "firewall"):
		return "firewall"
	case strings.Contains(t, "router"):
		return "router"
	case strings.Contains(t, "switch"):
		return "switch"
	case strings.Contains(t, "hypervisor"):
		return "hypervisor"
	case strings.Contains(t, "workstation") || strings.Contains(t, "desktop"):
		return "workstation"
	}
	for _, s := range d.Services {
		switch s.Port {
		case 3306, 5432, 1433, 1521, 27017, 6379:
			return "database"
		case 88, 389, 636:
			return "domain-controller"
		}
	}
	if len(d.Services) > 0 {
		return "server"
	}
	return "other"
}

// FromMap builds (or completes) a model from a network map: each device
// goes to the zone whose networks contain its address; without any zone,
// one flat zone holds everything (a map alone cannot see filtering: the
// auditor then corrects the model).
func FromMap(base Model, maps ...netmap.Map) Model {
	m := base
	m.Format = Format
	if len(m.Zones) == 0 {
		var nets []string
		for _, mp := range maps {
			if mp.Range != "" {
				nets = append(nets, mp.Range)
			}
		}
		m.Zones = []Zone{{ID: "reseau", Name: "Réseau unique (relevé)", Kind: ZoneFlat, Networks: nets}}
	}
	have := map[string]bool{}
	for _, a := range m.Assets {
		for _, ad := range a.Addresses {
			have[ad] = true
		}
	}
	for _, mp := range maps {
		for _, d := range mp.Devices {
			if have[d.Address] {
				continue
			}
			ip, err := netip.ParseAddr(d.Address)
			if err != nil {
				continue
			}
			zone := zoneOf(m.Zones, ip)
			if zone == "" {
				continue
			}
			a := Asset{ID: "h-" + strings.NewReplacer(".", "-", ":", "-").Replace(d.Address), Name: d.Address, Zone: zone, Kind: kindOf(d), Addresses: []string{d.Address}}
			for _, s := range d.Services {
				a.Ports = append(a.Ports, s.Port)
			}
			sort.Ints(a.Ports)
			m.Assets = append(m.Assets, a)
			have[d.Address] = true
		}
	}
	return m
}

func zoneOf(zs []Zone, ip netip.Addr) string {
	best, bits := "", -1
	for _, z := range zs {
		for _, n := range z.Networks {
			if p, err := netip.ParsePrefix(n); err == nil && p.Contains(ip) && p.Bits() > bits {
				best, bits = z.ID, p.Bits()
			}
		}
	}
	return best
}

// Observed is a flow seen on the network (E4: NetFlow, IPFIX, sFlow).
type Observed struct {
	Src, Dst string
	Port     int
}

// AddObserved adds the observed flows between zones (or to an asset),
// not justified unless the model already holds the same flow.
func (m *Model) AddObserved(obs []Observed) {
	assetByAddr := map[string]string{}
	for _, a := range m.Assets {
		for _, ad := range a.Addresses {
			assetByAddr[ad] = a.ID
		}
	}
	known := map[string]bool{}
	for _, f := range m.Flows {
		known[fmt.Sprintf("%s|%s|%d", f.From, f.To, f.Port)] = true
	}
	for _, o := range obs {
		src, err1 := netip.ParseAddr(o.Src)
		dst, err2 := netip.ParseAddr(o.Dst)
		if err1 != nil || err2 != nil || len(m.Flows) >= MaxFlows {
			continue
		}
		from, to := zoneOf(m.Zones, src), assetByAddr[o.Dst]
		if from == "" {
			from = internetZone(m.Zones)
		}
		if to == "" {
			to = zoneOf(m.Zones, dst)
		}
		if from == "" || to == "" {
			continue
		}
		k := fmt.Sprintf("%s|%s|%d", from, to, o.Port)
		if known[k] {
			continue
		}
		known[k] = true
		m.Flows = append(m.Flows, Flow{From: from, To: to, Port: o.Port, Source: "observed"})
	}
}

func internetZone(zs []Zone) string {
	for _, z := range zs {
		if z.Kind == ZoneInternet {
			return z.ID
		}
	}
	return ""
}
