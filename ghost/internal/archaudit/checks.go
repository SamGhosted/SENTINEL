// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package archaudit

import (
	"fmt"
	"sort"
	"strings"
)

// Gap is one gap of the architecture.
type Gap struct {
	ID       string   `json:"id"`
	Title    string   `json:"title"`
	Severity string   `json:"severity"` // high, medium, low
	CIA      string   `json:"cia"`      // C, I, A (one or more)
	Detail   string   `json:"detail"`
	Advice   string   `json:"advice"`
	Refs     []string `json:"refs"`
}

// Depth is the defence in depth of one critical asset: the filtering
// barriers between the Internet and it.
type Depth struct {
	Asset    string `json:"asset"`
	Barriers int    `json:"barriers"` // -1: not reachable from the Internet zone
}

// Result is the audit.
type Result struct {
	Gaps  []Gap   `json:"gaps"`
	Depth []Depth `json:"defence_in_depth"`
	CIA   struct {
		C, I, A int // gaps touching each
	} `json:"cia"`
}

var (
	refSegment = []string{"ANSSI, recommandations relatives à l'interconnexion d'un système d'information à Internet", "ANSSI, cloisonnement", "ISO/IEC 27001 A.8.22 (cloisonnement des réseaux)"}
	refNetwork = []string{"ISO/IEC 27001 A.8.20 (sécurité des réseaux)", "ISO/IEC 27001 A.8.21 (sécurité des services réseau)"}
	refAdmin   = []string{"ANSSI, recommandations relatives à l'administration sécurisée des SI", "ISO/IEC 27001 A.8.22"}
	refBackup  = []string{"ISO/IEC 27001 A.8.13 (sauvegarde)", "ISO/IEC 27001 A.8.14 (redondance)"}
	refLog     = []string{"ISO/IEC 27001 A.8.15 (journalisation)", "ISO/IEC 27001 A.8.16 (surveillance)"}
)

var dbPorts = map[int]bool{3306: true, 5432: true, 1433: true, 1521: true, 27017: true, 6379: true, 9200: true}
var adminPorts = map[int]bool{22: true, 23: true, 3389: true, 5900: true, 5985: true, 5986: true, 8006: true, 161: true, 2049: true}
var clearPorts = map[int]string{21: "FTP", 23: "Telnet", 80: "HTTP", 110: "POP3", 143: "IMAP", 389: "LDAP", 161: "SNMP", 5900: "VNC", 445: "SMB"}

// Audit runs the checks.
func Audit(m Model) Result {
	var r Result
	zone := map[string]Zone{}
	for _, z := range m.Zones {
		zone[z.ID] = z
	}
	assetZone := map[string]string{}
	byZone := map[string][]Asset{}
	for _, a := range m.Assets {
		assetZone[a.ID] = a.Zone
		byZone[a.Zone] = append(byZone[a.Zone], a)
	}
	zoneOfEnd := func(id string) string {
		if z, ok := assetZone[id]; ok {
			return z
		}
		return id
	}
	add := func(g Gap) { r.Gaps = append(r.Gaps, g) }

	// 1. Flat networks: servers (or databases) and workstations together.
	for _, z := range m.Zones {
		kinds := map[string]int{}
		for _, a := range byZone[z.ID] {
			kinds[a.Kind]++
		}
		servers := kinds["server"] + kinds["database"] + kinds["domain-controller"] + kinds["backup"]
		if (z.Kind == ZoneFlat || kinds["workstation"] > 0) && servers > 0 && len(byZone[z.ID]) > 1 {
			names := assetNames(byZone[z.ID], 8)
			add(Gap{ID: "ARCH-FLAT-" + z.ID, Title: "Réseau à plat : serveurs et autres machines dans une même zone sans filtrage", Severity: "high", CIA: "CIA",
				Detail: fmt.Sprintf("La zone « %s » réunit %d machines (%s) sans filtrage entre elles : une machine compromise atteint directement les autres.", z.Name, len(byZone[z.ID]), names),
				Advice: "Séparer au moins une zone serveurs, une zone postes et une zone d'administration, avec un pare-feu qui n'autorise entre elles que les flux nécessaires (liste des flux justifiés).",
				Refs:   refSegment})
		}
	}
	// 2. Workstation zone reaching a database directly; admin zone isolation.
	filtered := map[[2]string]bool{}
	connected := map[[2]string]bool{}
	for _, l := range m.Links {
		connected[[2]string{l.A, l.B}], connected[[2]string{l.B, l.A}] = true, true
		if l.Filtering {
			filtered[[2]string{l.A, l.B}], filtered[[2]string{l.B, l.A}] = true, true
		}
	}
	for _, f := range m.Flows {
		from, to := zoneOfEnd(f.From), zoneOfEnd(f.To)
		if from == to {
			continue
		}
		toAsset := assetOf(m.Assets, f.To)
		if zone[from].Kind == ZoneWorkstations && (dbPorts[f.Port] || (toAsset != nil && toAsset.Kind == "database")) {
			add(Gap{ID: fmt.Sprintf("ARCH-WS-DB-%s-%s-%d", from, f.To, f.Port), Title: "Un poste peut joindre directement une base de données", Severity: "high", CIA: "CI",
				Detail: fmt.Sprintf("Flux %s → %s sur le port %d.", from, f.To, f.Port), Advice: "Faire passer l'accès aux données par le serveur d'application ; bloquer les ports de base de données depuis les postes.", Refs: refSegment})
		}
		if !f.Justified {
			add(Gap{ID: fmt.Sprintf("ARCH-UNJUST-%s-%s-%d", from, f.To, f.Port), Title: "Flux non justifié entre zones", Severity: "medium", CIA: "CI",
				Detail: fmt.Sprintf("Flux %s %s → %s sur le port %d (%s) sans règle ni justification.", f.Source, f.From, f.To, f.Port, f.Protocol),
				Advice: "Justifier ce flux (besoin, responsable) dans la matrice des flux, ou le bloquer.", Refs: refNetwork})
		}
		if (zone[from].Kind == ZoneInternet) && adminPorts[f.Port] {
			add(Gap{ID: fmt.Sprintf("ARCH-ADMIN-EXPOSED-%s-%d", f.To, f.Port), Title: "Administration exposée sur Internet", Severity: "high", CIA: "CIA",
				Detail: fmt.Sprintf("Le port d'administration %d de %s est joignable depuis Internet.", f.Port, f.To),
				Advice: "Réserver l'administration à une zone dédiée, joignable seulement par VPN avec double authentification ou par un bastion.", Refs: refAdmin})
		}
		if name, clear := clearPorts[f.Port]; clear && (f.Encrypted == nil || !*f.Encrypted) {
			add(Gap{ID: fmt.Sprintf("ARCH-CLEAR-%s-%s-%d", from, f.To, f.Port), Title: "Flux sensible non chiffré", Severity: "medium", CIA: "CI",
				Detail: fmt.Sprintf("Flux %s (%d) en clair entre %s et %s.", name, f.Port, from, f.To),
				Advice: "Utiliser la version chiffrée du protocole (SFTP, SSH, HTTPS, IMAPS, LDAPS, SNMPv3…) ou un tunnel chiffré.", Refs: refNetwork})
		}
	}
	for _, z := range m.Zones {
		if z.Kind != ZoneAdmin {
			continue
		}
		for _, l := range m.Links {
			if (l.A == z.ID || l.B == z.ID) && !l.Filtering {
				other := l.B
				if other == z.ID {
					other = l.A
				}
				add(Gap{ID: "ARCH-ADMIN-OPEN-" + other, Title: "Zone d'administration non isolée", Severity: "high", CIA: "CIA",
					Detail: fmt.Sprintf("La zone d'administration est reliée à « %s » sans filtrage.", other),
					Advice: "Isoler la zone d'administration : seuls les postes d'administration dédiés y accèdent, par des flux filtrés.", Refs: refAdmin})
			}
		}
	}
	if !hasKind(m.Zones, ZoneAdmin) && len(m.Assets) > 3 {
		add(Gap{ID: "ARCH-ADMIN-NONE", Title: "Pas de zone d'administration dédiée", Severity: "medium", CIA: "CI",
			Detail: "L'administration des équipements se fait depuis les mêmes zones que l'usage courant.", Advice: "Créer une zone d'administration et des postes d'administration dédiés (modèle « tiers » de l'ANSSI).", Refs: refAdmin})
	}
	// 3. Single points of failure.
	count := map[string]int{}
	for _, a := range m.Assets {
		count[a.Kind]++
	}
	internetLinks := 0
	for _, l := range m.Links {
		if zone[l.A].Kind == ZoneInternet || zone[l.B].Kind == ZoneInternet {
			internetLinks++
			if !l.Redundant && count["firewall"] <= 1 {
				add(Gap{ID: "ARCH-SPOF-FW", Title: "Point unique de défaillance : un seul pare-feu", Severity: "medium", CIA: "A",
					Detail: "Le lien vers Internet repose sur un seul pare-feu, sans redondance.", Advice: "Prévoir un second pare-feu en haute disponibilité, ou une procédure de remplacement rapide documentée.", Refs: refBackup})
			}
		}
	}
	if internetLinks == 1 {
		add(Gap{ID: "ARCH-SPOF-LINK", Title: "Point unique de défaillance : un seul lien Internet", Severity: "low", CIA: "A",
			Detail: "Un seul lien vers Internet.", Advice: "Selon le besoin de disponibilité, un second lien d'un autre opérateur.", Refs: refBackup})
	}
	if count["domain-controller"] == 1 {
		add(Gap{ID: "ARCH-SPOF-DC", Title: "Point unique de défaillance : un seul contrôleur de domaine", Severity: "medium", CIA: "A",
			Detail: "Un seul contrôleur de domaine : sa perte bloque les connexions.", Advice: "Ajouter un second contrôleur de domaine, sur un autre hôte physique.", Refs: refBackup})
	}
	// 4. Backups.
	if !hasFunction(m.Assets, "backup") && count["server"]+count["database"] > 0 {
		add(Gap{ID: "ARCH-BACKUP-NONE", Title: "Aucune fonction de sauvegarde dans l'architecture", Severity: "high", CIA: "IA",
			Detail: "Le modèle ne montre aucun équipement de sauvegarde.", Advice: "Mettre en place une sauvegarde avec une copie isolée ou immuable, vérifiée (E14).", Refs: refBackup})
	}
	// 5. Logging and detection per zone.
	for _, z := range m.Zones {
		if z.Kind == ZoneInternet || len(byZone[z.ID]) == 0 {
			continue
		}
		if !zoneCovered(byZone[z.ID], m.Assets, "logging") || !zoneCovered(byZone[z.ID], m.Assets, "detection") {
			add(Gap{ID: "ARCH-LOG-" + z.ID, Title: "Zone sans journalisation centralisée ni détection", Severity: "medium", CIA: "I",
				Detail: fmt.Sprintf("Aucune fonction de journalisation et de détection ne couvre la zone « %s ».", z.Name),
				Advice: "Envoyer les journaux de la zone à la collecte GHOST (syslog, agents) et y activer la détection.", Refs: refLog})
		}
	}
	// 6. Defence in depth: filtering barriers from the Internet zone.
	inet := internetZone(m.Zones)
	for _, a := range m.Assets {
		if !a.Critical {
			continue
		}
		d := Depth{Asset: a.ID, Barriers: barriers(m.Links, inet, a.Zone)}
		r.Depth = append(r.Depth, d)
		if inet != "" && d.Barriers >= 0 && d.Barriers < 2 {
			add(Gap{ID: "ARCH-DEPTH-" + a.ID, Title: "Défense en profondeur insuffisante pour un actif critique", Severity: "high", CIA: "CIA",
				Detail: fmt.Sprintf("Entre Internet et %s : %d barrière(s) filtrante(s).", a.Name, d.Barriers),
				Advice: "Placer au moins deux barrières filtrantes (par exemple pare-feu périmétrique puis filtrage de la zone serveurs) devant chaque actif critique.", Refs: refSegment})
		}
	}
	sort.SliceStable(r.Gaps, func(i, j int) bool { return rank(r.Gaps[i].Severity) > rank(r.Gaps[j].Severity) })
	for _, g := range r.Gaps {
		if strings.Contains(g.CIA, "C") {
			r.CIA.C++
		}
		if strings.Contains(g.CIA, "I") {
			r.CIA.I++
		}
		if strings.Contains(g.CIA, "A") {
			r.CIA.A++
		}
	}
	return r
}

func rank(s string) int { return map[string]int{"high": 3, "medium": 2, "low": 1}[s] }

func assetOf(as []Asset, id string) *Asset {
	for i := range as {
		if as[i].ID == id {
			return &as[i]
		}
	}
	return nil
}

func assetNames(as []Asset, n int) string {
	var out []string
	for i, a := range as {
		if i == n {
			out = append(out, "…")
			break
		}
		out = append(out, a.Name)
	}
	return strings.Join(out, ", ")
}

func hasKind(zs []Zone, k string) bool {
	for _, z := range zs {
		if z.Kind == k {
			return true
		}
	}
	return false
}

func hasFunction(as []Asset, f string) bool {
	for _, a := range as {
		for _, x := range a.Functions {
			if x == f {
				return true
			}
		}
	}
	return false
}

// zoneCovered: an asset of the zone provides the function, or a central
// one (in any zone) does and the zone is not empty of senders.
func zoneCovered(zoneAssets, all []Asset, f string) bool {
	return hasFunction(zoneAssets, f) || hasFunction(all, f)
}

// barriers counts the filtering links on the path with the most of them
// avoided: the fewest barriers an attacker path from the Internet zone to
// target crosses (breadth-first on zones). -1 when not reachable.
func barriers(links []Link, from, to string) int {
	if from == "" {
		return -1
	}
	if from == to {
		return 0
	}
	type state struct {
		zone string
		cost int
	}
	best := map[string]int{from: 0}
	queue := []state{{from, 0}}
	for len(queue) > 0 {
		s := queue[0]
		queue = queue[1:]
		for _, l := range links {
			next := ""
			switch s.zone {
			case l.A:
				next = l.B
			case l.B:
				next = l.A
			default:
				continue
			}
			c := s.cost
			if l.Filtering {
				c++
			}
			if old, ok := best[next]; !ok || c < old {
				best[next] = c
				queue = append(queue, state{next, c})
			}
		}
	}
	if c, ok := best[to]; ok {
		return c
	}
	return -1
}
