// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package archaudit

import (
	"encoding/xml"
	"errors"
	"fmt"
	"html"
	"regexp"
	"sort"
	"strings"
	"time"
)

// SVG draws the model: one box per zone with its assets, the links between
// zones (solid when filtering, dashed red when not). Text is escaped.
func SVG(m Model, gaps []Gap) string {
	const boxW, boxH, gap = 250.0, 0.0, 40.0
	zones := append([]Zone(nil), m.Zones...)
	order := map[string]int{ZoneInternet: 0, ZoneDMZ: 1, ZoneFlat: 2, ZoneServers: 2, ZoneAdmin: 3, ZoneWorkstations: 4, ZoneGuest: 5, ZoneIndustrial: 6}
	sort.SliceStable(zones, func(i, j int) bool { return order[zones[i].Kind] < order[zones[j].Kind] })
	byZone := map[string][]Asset{}
	for _, a := range m.Assets {
		byZone[a.Zone] = append(byZone[a.Zone], a)
	}
	pos := map[string][2]float64{}
	var b strings.Builder
	maxH := 0.0
	for i, z := range zones {
		h := 50 + 18*float64(min(len(byZone[z.ID]), 25))
		maxH = max(maxH, h)
		pos[z.ID] = [2]float64{20 + float64(i)*(boxW+gap), h}
	}
	width := 40 + float64(len(zones))*(boxW+gap)
	height := maxH + 120
	fmt.Fprintf(&b, `<svg xmlns="http://www.w3.org/2000/svg" width="%.0f" height="%.0f" font-family="Helvetica,Arial,sans-serif" font-size="11">`, width, height)
	fmt.Fprintf(&b, `<rect width="100%%" height="100%%" fill="#ffffff"/>`)
	// Links first, under the boxes.
	for li, l := range m.Links {
		pa, pb := pos[l.A], pos[l.B]
		x1, x2 := pa[0]+boxW/2, pb[0]+boxW/2
		y := maxH + 40 + float64(li%3)*14
		style := `stroke="#1f4e8c" stroke-width="2"`
		label := "filtré"
		if !l.Filtering {
			style = `stroke="#c0392b" stroke-width="2" stroke-dasharray="6,4"`
			label = "sans filtrage"
		}
		if l.Via != "" {
			label += " (" + l.Via + ")"
		}
		fmt.Fprintf(&b, `<path d="M%.0f %.0f V%.0f H%.0f V%.0f" fill="none" %s/>`, x1, pa[1]+30, y, x2, pb[1]+30, style)
		fmt.Fprintf(&b, `<text x="%.0f" y="%.0f" fill="#555">%s</text>`, (x1+x2)/2-30, y-3, html.EscapeString(label))
	}
	for _, z := range zones {
		p := pos[z.ID]
		fill := map[string]string{ZoneInternet: "#fdecea", ZoneDMZ: "#fff4e5", ZoneAdmin: "#eaf2fb", ZoneWorkstations: "#eefaf0", ZoneFlat: "#fbeeee"}[z.Kind]
		if fill == "" {
			fill = "#f4f6f8"
		}
		fmt.Fprintf(&b, `<rect x="%.0f" y="30" width="%.0f" height="%.0f" rx="8" fill="%s" stroke="#7a8ca5"/>`, p[0], boxW, p[1], fill)
		fmt.Fprintf(&b, `<text x="%.0f" y="48" font-weight="bold">%s</text>`, p[0]+10, html.EscapeString(clip(z.Name+" ("+z.Kind+")", 40)))
		for i, a := range byZone[z.ID] {
			if i == 25 {
				fmt.Fprintf(&b, `<text x="%.0f" y="%.0f">… %d de plus</text>`, p[0]+14, 68+18*float64(i), len(byZone[z.ID])-25)
				break
			}
			mark := ""
			if a.Critical {
				mark = " ★"
			}
			fmt.Fprintf(&b, `<text x="%.0f" y="%.0f">%s</text>`, p[0]+14, 68+18*float64(i), html.EscapeString(clip(a.Kind+" · "+a.Name+mark, 42)))
		}
	}
	fmt.Fprintf(&b, `<text x="20" y="%.0f" fill="#c0392b">%d écart(s) relevé(s) — détail dans le rapport</text>`, height-10, len(gaps))
	b.WriteString(`</svg>`)
	_ = boxH
	return b.String()
}

func clip(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		return string(r[:n-1]) + "…"
	}
	return s
}

// Questions is the interview and site visit grid of an architecture audit.
var Questions = []string{
	"Un schéma d'architecture à jour existe-t-il, validé par le responsable informatique ?",
	"La matrice des flux autorisés entre zones est-elle écrite, avec un responsable pour chaque flux ?",
	"L'administration se fait-elle depuis des postes dédiés, dans une zone d'administration ?",
	"Les équipements réseau et de sécurité sont-ils dans un local fermé, à accès tracé (visite sur site) ?",
	"Les sauvegardes sont-elles hors du réseau principal, avec une copie isolée ?",
	"Les liens et équipements critiques sont-ils redondés, ou une procédure de remplacement existe-t-elle ?",
	"Les journaux de chaque zone sont-ils centralisés et surveillés ?",
	"Les accès des prestataires passent-ils par un point unique, filtré et journalisé ?",
}

// DrawIO reads a draw.io (diagrams.net) uncompressed XML export: the
// containers (swimlanes or groups) become zones, the shapes inside them
// assets, the edges between containers links (to be qualified by the
// auditor: filtering is not drawn). A compressed diagram is refused (export
// it uncompressed).
func DrawIO(raw []byte, org string) (Model, error) {
	var doc struct {
		Diagrams []struct {
			Model struct {
				Root struct {
					Cells []struct {
						ID     string `xml:"id,attr"`
						Value  string `xml:"value,attr"`
						Style  string `xml:"style,attr"`
						Parent string `xml:"parent,attr"`
						Vertex string `xml:"vertex,attr"`
						Edge   string `xml:"edge,attr"`
						Source string `xml:"source,attr"`
						Target string `xml:"target,attr"`
					} `xml:"mxCell"`
				} `xml:"root"`
			} `xml:"mxGraphModel"`
			Text string `xml:",chardata"`
		} `xml:"diagram"`
	}
	if len(raw) > 16<<20 {
		return Model{}, errors.New("archaudit: diagram too large")
	}
	if err := xml.Unmarshal(raw, &doc); err != nil || len(doc.Diagrams) == 0 {
		return Model{}, errors.New("archaudit: not a draw.io export (mxfile)")
	}
	cells := doc.Diagrams[0].Model.Root.Cells
	if len(cells) == 0 {
		return Model{}, errors.New("archaudit: compressed or empty diagram: export it uncompressed (Fichier > Propriétés > Compressé : non)")
	}
	m := Model{Format: Format, Org: org}
	isZone := map[string]bool{}
	for _, c := range cells {
		if c.Vertex == "1" && (strings.Contains(c.Style, "swimlane") || strings.Contains(c.Style, "group") || strings.Contains(c.Style, "container=1")) {
			id := safeID("z-" + c.ID)
			m.Zones = append(m.Zones, Zone{ID: id, Name: label(c.Value, "zone "+c.ID), Kind: guessZone(c.Value)})
			isZone[c.ID] = true
		}
	}
	if len(m.Zones) == 0 {
		m.Zones = []Zone{{ID: "reseau", Name: "Réseau (schéma sans zones)", Kind: ZoneFlat}}
	}
	for _, c := range cells {
		if c.Vertex != "1" || isZone[c.ID] {
			continue
		}
		zone := m.Zones[0].ID
		if isZone[c.Parent] {
			zone = safeID("z-" + c.Parent)
		}
		m.Assets = append(m.Assets, Asset{ID: safeID("a-" + c.ID), Name: label(c.Value, "élément "+c.ID), Zone: zone, Kind: guessKind(c.Value + " " + c.Style)})
	}
	for _, c := range cells {
		if c.Edge == "1" && isZone[c.Source] && isZone[c.Target] && c.Source != c.Target {
			m.Links = append(m.Links, Link{A: safeID("z-" + c.Source), B: safeID("z-" + c.Target)})
		}
	}
	return m, m.Check()
}

var tagRE = regexp.MustCompile(`<[^>]*>`)

func label(v, def string) string {
	v = strings.TrimSpace(html.UnescapeString(tagRE.ReplaceAllString(v, " ")))
	v = strings.Join(strings.Fields(v), " ")
	if v == "" {
		return def
	}
	return clip(v, 80)
}

var unsafeID = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

func safeID(s string) string {
	s = unsafeID.ReplaceAllString(s, "-")
	if len(s) > 64 {
		s = s[:64]
	}
	return s
}

func guessZone(v string) string {
	l := strings.ToLower(v)
	switch {
	case strings.Contains(l, "internet"):
		return ZoneInternet
	case strings.Contains(l, "dmz"):
		return ZoneDMZ
	case strings.Contains(l, "admin"):
		return ZoneAdmin
	case strings.Contains(l, "poste") || strings.Contains(l, "user") || strings.Contains(l, "bureau"):
		return ZoneWorkstations
	case strings.Contains(l, "invit") || strings.Contains(l, "guest") || strings.Contains(l, "wifi"):
		return ZoneGuest
	case strings.Contains(l, "indus") || strings.Contains(l, "ot") || strings.Contains(l, "scada"):
		return ZoneIndustrial
	}
	return ZoneServers
}

func guessKind(v string) string {
	l := strings.ToLower(v)
	for _, k := range []struct{ word, kind string }{{"firewall", "firewall"}, {"pare-feu", "firewall"}, {"router", "router"}, {"routeur", "router"},
		{"switch", "switch"}, {"commutateur", "switch"}, {"sql", "database"}, {"base de données", "database"}, {"database", "database"},
		{"contrôleur", "domain-controller"}, {" ad ", "domain-controller"}, {"sauvegarde", "backup"}, {"backup", "backup"},
		{"poste", "workstation"}, {"pc", "workstation"}, {"siem", "siem"}, {"proxmox", "hypervisor"}, {"esx", "hypervisor"}, {"serveur", "server"}, {"server", "server"}} {
		if strings.Contains(" "+l+" ", k.word) {
			return k.kind
		}
	}
	return "other"
}

// Report writes the architecture report (Markdown): the CIA summary, the
// gaps with their references, the defence in depth, the interview, and the
// target plan.
func Report(m Model, r Result, now time.Time) string {
	var s strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&s, f, a...); s.WriteByte('\n') }
	w("# Audit d'architecture — %s", m.Org)
	w("")
	w("*Établi le %s (UTC) par GHOST à partir du modèle d'architecture (%d zones, %d équipements, %d flux). Le schéma est joint (SVG).*", now.UTC().Format("02/01/2006"), len(m.Zones), len(m.Assets), len(m.Flows))
	w("")
	w("## Synthèse")
	w("")
	w("- %d écart(s) : confidentialité %d, intégrité %d, disponibilité %d.", len(r.Gaps), r.CIA.C, r.CIA.I, r.CIA.A)
	w("")
	w("## Écarts")
	w("")
	for _, g := range r.Gaps {
		w("### %s (%s, %s)", g.Title, map[string]string{"high": "gravité élevée", "medium": "gravité moyenne", "low": "gravité faible"}[g.Severity], g.CIA)
		w("")
		w("- Constat : %s", g.Detail)
		w("- Recommandation : %s", g.Advice)
		w("- Références : %s", strings.Join(g.Refs, " ; "))
		w("")
	}
	if len(r.Depth) > 0 {
		w("## Défense en profondeur (actifs critiques)")
		w("")
		for _, d := range r.Depth {
			txt := fmt.Sprintf("%d barrière(s) filtrante(s) depuis Internet", d.Barriers)
			if d.Barriers < 0 {
				txt = "non joignable depuis Internet dans le modèle"
			}
			w("- %s : %s", d.Asset, txt)
		}
		w("")
	}
	if len(m.Interview) > 0 {
		w("## Entretiens et visite")
		w("")
		for _, a := range m.Interview {
			w("- %s — **%s**%s", a.Question, a.Answer, func() string {
				if a.Comment != "" {
					return " : " + a.Comment
				}
				return ""
			}())
		}
		w("")
	}
	w("## Plan cible")
	w("")
	w("1. Zones : Internet, DMZ (services exposés), serveurs, postes, administration (postes dédiés), invités, et sauvegarde isolée ; industriel séparé s'il y en a.")
	w("2. Filtrage : un pare-feu entre chaque zone, avec une matrice des flux justifiés ; refus par défaut.")
	w("3. Administration : seulement depuis la zone d'administration, par bastion ou VPN avec double authentification.")
	w("4. Défense en profondeur : au moins deux barrières filtrantes entre Internet et chaque actif critique.")
	w("5. Journalisation et détection dans chaque zone, centralisées dans GHOST.")
	w("6. Redondance des équipements critiques (pare-feu, contrôleur de domaine, lien Internet) selon le besoin de disponibilité.")
	return s.String()
}
