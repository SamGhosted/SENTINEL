// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package threatintel

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/vuln"
	"github.com/SamGhosted/SENTINEL/ghost/internal/vulnprio"
)

// ReportFormat identifies a match report.
const ReportFormat = "ghost.intel.match.v1"

// Statuses of an exposure, kept apart as the product requires: GHOST never
// says "vulnerable" from a version alone.
const (
	// StatusPotential: the announced product and version fall in an
	// affected range. A banner or a package list is what the software
	// claims; backported fixes are common. To be checked.
	StatusPotential = "potentially_applicable"
	// StatusUnassessable: a component GHOST cannot judge (no version, or a
	// product no source covers).
	StatusUnassessable = "cannot_be_assessed"
)

// Plain is the explanation for a non-specialist.
type Plain struct {
	What        string `json:"what"`
	Consequence string `json:"consequence"`
	Action      string `json:"action"`
	Urgency     string `json:"urgency"`
}

// Proposal is something a human may decide to do. Nothing in a match
// report is ever executed by itself.
type Proposal struct {
	// Red: a non-intrusive verification through the guarded path (decision
	// point, mandate, journal), never an exploitation.
	RedEngine    string `json:"red_engine,omitempty"`
	RedTechnique string `json:"red_technique,omitempty"`
	RedLevel     string `json:"red_level,omitempty"`
	RedWhy       string `json:"red_why,omitempty"`
	// Blue: the built-in rules that watch what an exploitation attempt
	// would look like for this kind of software, to check they are enabled
	// and their source is connected.
	BlueRules []string `json:"blue_rules,omitempty"`
	BlueWhy   string   `json:"blue_why,omitempty"`
}

// Exposure is one weakness on one asset.
type Exposure struct {
	vulnprio.Item
	ExposureStatus string   `json:"exposure_status"`
	New            bool     `json:"new_since_previous_pack"`
	NVD            *Summary `json:"nvd,omitempty"`
	References     []string `json:"references"`
	Plain          Plain    `json:"plain"`
	Proposal       Proposal `json:"proposal"`
}

// Unassessed is a component no source could judge.
type Unassessed struct {
	Component vuln.Component `json:"component"`
	Reason    string         `json:"reason"`
}

// Report is the result of matching a pack against an inventory.
type Report struct {
	Format      string             `json:"format"`
	At          time.Time          `json:"at"`
	Pack        string             `json:"pack"`
	PackDigest  string             `json:"pack_digest"`
	Previous    string             `json:"previous_pack,omitempty"`
	Freshness   vulnprio.Freshness `json:"freshness"`
	Components  int                `json:"components_checked"`
	Exposures   []Exposure         `json:"exposures"`
	Unassessed  []Unassessed       `json:"unassessed"`
	NewKEV      []string           `json:"new_kev_since_previous_pack,omitempty"`
	Counts      map[string]int     `json:"counts_by_priority"`
	Limits      []string           `json:"limits"`
	Complete    bool               `json:"complete"`
	InventoryOf string             `json:"inventory_source"`
}

var webProducts = map[string]bool{"nginx": true, "apache": true, "httpd": true, "microsoft-iis": true, "lighttpd": true,
	"tomcat": true, "jetty": true, "haproxy": true, "squid": true, "php": true, "wordpress": true}
var remoteProducts = map[string]bool{"openssh": true, "dropbear": true}
var mailProducts = map[string]bool{"exim": true, "postfix": true, "dovecot": true}
var dataProducts = map[string]bool{"mysql": true, "mariadb": true, "postgresql": true, "redis": true}

// Match correlates the pack with the components of an inventory (a
// network map or a host audit, as produced by ghostd netmap or host-audit).
// prev, when given, marks what is new since the previous pack.
func Match(p Pack, evidence []byte, prev *Pack, criticality map[string]string, now time.Time) (Report, error) {
	comps, source, err := vuln.ComponentsFromNetmap(evidence)
	if err != nil {
		var err2 error
		comps, source, err2 = vuln.ComponentsFromHostaudit(evidence)
		if err2 != nil {
			return Report{}, errors.New("threatintel: the inventory is neither a network map nor a host audit")
		}
	}
	r := Report{Format: ReportFormat, At: now.UTC(), Pack: p.Version, PackDigest: p.Digest(), Previous: "",
		Components: len(comps), Exposures: []Exposure{}, Unassessed: []Unassessed{}, Counts: map[string]int{},
		InventoryOf: source}
	if prev != nil {
		r.Previous = prev.Version
	}
	covered := map[string]bool{}
	for _, e := range p.CVEData.Entries {
		covered[e.Product] = true
	}
	var judged []vuln.Component
	for _, c := range comps {
		switch {
		case c.Version == "":
			r.Unassessed = append(r.Unassessed, Unassessed{c, "no version announced: the weaknesses of this software cannot be checked from the network"})
		case !covered[c.Product]:
			r.Unassessed = append(r.Unassessed, Unassessed{c, "no source of the pack covers this product: unknown, not safe"})
		default:
			judged = append(judged, c)
		}
	}
	matches, complete := vuln.Correlate(p.CVEData, judged)
	rep := vuln.Report{Format: vuln.ReportFormat, Matches: matches, Complete: complete}
	pr := vulnprio.Prioritize(rep, p.KEVOf(), p.EPSSOf(), criticality, now)
	r.Freshness, r.Complete = pr.Freshness, complete
	newKEV, newEntries := NewSince(p, prev)
	isNew := map[string]bool{}
	for _, id := range append(append([]string(nil), newKEV...), newEntries...) {
		isNew[id] = true
	}
	for _, it := range pr.Items {
		x := Exposure{Item: it, ExposureStatus: StatusPotential, New: isNew[it.CVE],
			References: []string{"https://nvd.nist.gov/vuln/detail/" + it.CVE}}
		if s, ok := p.Summaries[it.CVE]; ok {
			s := s
			x.NVD = &s
		}
		if it.KEV {
			x.References = append(x.References, "https://www.cisa.gov/known-exploited-vulnerabilities-catalog")
		}
		x.Plain = plain(it)
		x.Proposal = proposal(it)
		r.Exposures = append(r.Exposures, x)
		r.Counts[it.Priority]++
	}
	// The new KEV entries that concern this inventory come first.
	sort.SliceStable(r.Exposures, func(i, j int) bool { return r.Exposures[i].New && !r.Exposures[j].New })
	for _, id := range newKEV {
		for _, x := range r.Exposures {
			if x.CVE == id {
				r.NewKEV = append(r.NewKEV, id)
				break
			}
		}
	}
	r.Limits = append(pr.Limits,
		"a version match is a hypothesis: distributions often fix a weakness without changing the announced version; a non-intrusive check confirms or clears it",
		"software that announces no version, or that no source covers, is listed as unassessed, never as safe",
		"the proposals are for a human to decide; nothing is applied by this report")
	return r, nil
}

func plain(it vulnprio.Item) Plain {
	where := it.Component.Target
	sw := it.Component.Product + " " + it.Component.Version
	p := Plain{
		What: fmt.Sprintf("Le logiciel %s, présent sur %s, figure dans la liste des versions touchées par la faiblesse %s.", sw, where, it.CVE),
		Action: fmt.Sprintf("Mettre à jour %s vers une version corrigée (voir le bulletin de l'éditeur), puis relancer la vérification pour confirmer la correction.",
			it.Component.Product),
	}
	switch {
	case it.KEV && it.Ransomware:
		p.Consequence = "Cette faiblesse est déjà utilisée par des attaquants, y compris pour des rançongiciels : le risque est concret, pas théorique."
		p.Urgency = "immédiatement"
	case it.KEV:
		p.Consequence = "Cette faiblesse est déjà utilisée par des attaquants dans le monde (catalogue CISA KEV)."
		p.Urgency = "dans les 48 heures"
	case it.EPSS >= 0.1:
		p.Consequence = fmt.Sprintf("La probabilité qu'elle soit exploitée dans les 30 prochains jours est estimée à %.0f %% (EPSS).", it.EPSS*100)
		p.Urgency = "dans la semaine"
	case it.CVSS >= 9:
		p.Consequence = "Sa gravité technique est critique, même si aucune exploitation n'est connue à ce jour."
		p.Urgency = "dans la semaine"
	default:
		p.Consequence = "Aucune exploitation n'est connue à ce jour ; la correction peut être planifiée."
		p.Urgency = "à la prochaine maintenance"
	}
	if it.Exposed {
		p.Consequence += " Le service est joignable par le réseau."
	}
	return p
}

func proposal(it vulnprio.Item) Proposal {
	var x Proposal
	if it.Component.Source == "netmap" || strings.Contains(it.Component.Target, ":") {
		x.RedEngine, x.RedTechnique, x.RedLevel = "fingerprint", "service-fingerprint", "L2"
		x.RedWhy = "relire la version annoncée par le service, sous mandat, sans rien exploiter ; une version corrigée fait disparaître l'exposition"
	} else {
		x.RedEngine, x.RedTechnique, x.RedLevel = "hostaudit", "host-inventory", "L1"
		x.RedWhy = "relire la liste des paquets installés de la machine (lecture seule)"
	}
	p := it.Component.Product
	switch {
	case webProducts[p]:
		x.BlueRules = []string{"web.attack-requests.source", "web.scanner.source", "web.server-errors-spike.host", "web.site-down.host"}
		x.BlueWhy = "une tentative d'exploitation d'un serveur web laisse des requêtes anormales dans son journal d'accès"
	case remoteProducts[p]:
		x.BlueRules = []string{"auth.failures.source", "auth.success-after-failures", "auth.new-source.account"}
		x.BlueWhy = "un accès à distance attaqué montre des échecs de connexion puis, parfois, une réussite inhabituelle"
	case mailProducts[p]:
		x.BlueRules = []string{"auth.failures.source", "auth.many-accounts.source"}
		x.BlueWhy = "un serveur de messagerie attaqué montre des essais d'authentification en série"
	case dataProducts[p]:
		x.BlueRules = []string{"network.many-ports.source", "auth.failures.source"}
		x.BlueWhy = "une base de données attaquée est d'abord sondée depuis le réseau"
	}
	if it.Ransomware {
		x.BlueRules = append(x.BlueRules, "file.mass-change.host", "audit.trail-cleared")
		x.BlueWhy += " ; cette faiblesse sert à des rançongiciels : surveiller les modifications massives de fichiers"
	}
	return x
}
