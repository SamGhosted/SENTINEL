// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package home

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// Incidents: instead of one alert per signal, the home mode groups the
// signals of one device over a day and raises one incident, explained in
// five points a person without IT knowledge can act on. Weak signals alone
// (one blocked domain) stay events; they become an incident when they repeat
// or meet another signal on the same device.

// Explanation is the five points shown for an incident.
type Explanation struct {
	What   string   `json:"what"`    // ce qui s'est passé
	Why    string   `json:"why"`     // pourquoi c'est suspect
	AtRisk string   `json:"at_risk"` // ce qui est en jeu
	Risk   string   `json:"risk"`    // niveau de risque, en mots
	Do     []string `json:"do"`      // que faire, dans l'ordre
}

// Incident groups the signals of one device.
type Incident struct {
	ID       string      `json:"id"`
	Rule     string      `json:"rule"`
	Device   string      `json:"device,omitempty"`
	Label    string      `json:"label,omitempty"`
	Title    string      `json:"title"`
	Severity string      `json:"severity"`
	Opened   time.Time   `json:"opened"`
	Updated  time.Time   `json:"updated"`
	State    string      `json:"state"` // ouvert, traité
	Closed   time.Time   `json:"closed,omitempty"`
	ClosedBy string      `json:"closed_by,omitempty"`
	Explain  Explanation `json:"explain"`
	Timeline []Event     `json:"timeline"`
}

// Book keeps the events and the incidents (JSON files).
type Book struct {
	mu        sync.Mutex
	dir       string
	Events    []Event    `json:"events"`
	Incidents []Incident `json:"incidents"`
}

const (
	maxEvents = 2000
	window    = 24 * time.Hour
)

// OpenBook reads the book in dir.
func OpenBook(dir string) (*Book, error) {
	b := &Book{dir: dir}
	raw, err := os.ReadFile(filepath.Join(dir, "incidents.json")) // #nosec G304 -- the console's own workspace
	if errors.Is(err, os.ErrNotExist) {
		return b, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(raw, b); err != nil {
		return nil, errors.New("home: incidents.json is unreadable")
	}
	return b, nil
}

// Save writes the book.
func (b *Book) Save() error {
	b.mu.Lock()
	raw, _ := json.MarshalIndent(b, "", " ")
	b.mu.Unlock()
	return writeAtomic(filepath.Join(b.dir, "incidents.json"), raw)
}

// Add records events and returns the incidents opened or made worse.
func (b *Book) Add(ev []Event, now time.Time) []Incident {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(ev) == 0 {
		return nil
	}
	b.Events = append(b.Events, ev...)
	if len(b.Events) > maxEvents {
		b.Events = b.Events[len(b.Events)-maxEvents:]
	}
	var changed []Incident
	seen := map[string]bool{}
	for _, e := range ev {
		k := e.Device + "|" + e.Kind
		if seen[k] {
			continue
		}
		seen[k] = true
		recent := b.recent(e.Device, e.At)
		rule, sev, title, ok := correlate(e, recent)
		if !ok {
			continue
		}
		in := b.open(rule, e.Device)
		if in == nil {
			b.Incidents = append(b.Incidents, Incident{ID: fmt.Sprintf("inc-%s-%d", now.UTC().Format("20060102T150405"), len(b.Incidents)+1),
				Rule: rule, Device: e.Device, Label: e.Label, Opened: e.At, State: "ouvert"})
			in = &b.Incidents[len(b.Incidents)-1]
		}
		in.Updated, in.Title = e.At, title
		if rank(sev) > rank(in.Severity) {
			in.Severity = sev
		}
		if e.Label != "" {
			in.Label = e.Label
		}
		in.Timeline = recent
		in.Explain = explain(rule, in.Label, recent)
		changed = append(changed, *in)
	}
	return changed
}

func (b *Book) recent(dev string, at time.Time) []Event {
	var out []Event
	for _, e := range b.Events {
		if e.Device == dev && at.Sub(e.At) <= window && !e.At.After(at.Add(time.Minute)) {
			out = append(out, e)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].At.Before(out[j].At) })
	if len(out) > 50 {
		out = out[len(out)-50:]
	}
	return out
}

func (b *Book) open(rule, dev string) *Incident {
	for i := range b.Incidents {
		if b.Incidents[i].Rule == rule && b.Incidents[i].Device == dev && b.Incidents[i].State == "ouvert" {
			return &b.Incidents[i]
		}
	}
	return nil
}

// Close marks an incident handled.
func (b *Book) Close(id, by string, now time.Time) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	for i := range b.Incidents {
		if b.Incidents[i].ID == id {
			if b.Incidents[i].State != "ouvert" {
				return errors.New("incident déjà traité")
			}
			b.Incidents[i].State, b.Incidents[i].Closed, b.Incidents[i].ClosedBy = "traité", now, by
			return nil
		}
	}
	return errors.New("incident inconnu")
}

// Snapshot returns the incidents (open first, newest first) and the last
// events.
func (b *Book) Snapshot(events int) ([]Incident, []Event) {
	b.mu.Lock()
	defer b.mu.Unlock()
	in := append([]Incident(nil), b.Incidents...)
	sort.SliceStable(in, func(i, j int) bool {
		if (in[i].State == "ouvert") != (in[j].State == "ouvert") {
			return in[i].State == "ouvert"
		}
		return in[i].Updated.After(in[j].Updated)
	})
	ev := b.Events
	if len(ev) > events {
		ev = ev[len(ev)-events:]
	}
	out := make([]Event, len(ev))
	for i := range ev {
		out[i] = ev[len(ev)-1-i]
	}
	return in, out
}

func rank(s string) int {
	return map[string]int{"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}[s]
}

func count(l []Event, kind string) int {
	n := 0
	for _, e := range l {
		if e.Kind == kind {
			n++
		}
	}
	return n
}

func has(l []Event, kinds ...string) bool {
	for _, k := range kinds {
		if count(l, k) > 0 {
			return true
		}
	}
	return false
}

// correlate decides whether the device's recent signals make an incident.
func correlate(e Event, recent []Event) (rule, sev, title string, ok bool) {
	blocked := count(recent, "domaine-bloqué")
	pcWeak := has(recent, "pc-antivirus-coupé", "pc-pare-feu-coupé")
	switch {
	case blocked > 0 && pcWeak:
		return "pc-affaibli-et-contacts-malveillants", "critical", "Un ordinateur sans protection a tenté de joindre des sites malveillants", true
	case blocked > 0 && has(recent, "nouvel-appareil", "appareil-refusé"):
		return "nouvel-appareil-malveillant", "high", "Un appareil inconnu contacte des sites malveillants", true
	case blocked >= 5:
		return "contacts-malveillants-répétés", "high", "Un appareil contacte sans cesse des sites malveillants", true
	case e.Kind == "appareil-refusé":
		return "appareil-refusé", "high", "Un appareil que vous ne reconnaissez pas est connecté", true
	case e.Kind == "port-ouvert" && has(recent, "faille-exploitée"):
		return "faille-exposée", "critical", "Un appareil avec une faille exploitée est accessible depuis Internet", true
	case e.Kind == "port-ouvert" && e.Severity != "info":
		return "port-ouvert", "high", "Un appareil s'est rendu accessible depuis Internet", true
	case e.Kind == "faille-exploitée":
		return "faille-exploitée", e.Severity, "Un de vos appareils a une faille utilisée par des pirates", true
	case pcWeak:
		return "pc-affaibli", "high", "La protection d'un ordinateur est coupée", true
	case e.Kind == "pc-nouvel-administrateur" && has(recent, "pc-nouveau-démarrage", "pc-connexions-échouées", "domaine-bloqué"):
		return "pc-prise-de-contrôle", "critical", "Signes d'une prise de contrôle d'un ordinateur", true
	case e.Kind == "pc-nouvel-administrateur":
		return "pc-nouvel-administrateur", "high", "Un nouveau compte administrateur est apparu sur un ordinateur", true
	case e.Kind == "pc-connexions-échouées":
		return "pc-mot-de-passe-attaqué", "high", "Quelqu'un essaie de deviner le mot de passe d'un ordinateur", true
	}
	return "", "", "", false
}

// explain writes the five points of an incident.
func explain(rule, label string, recent []Event) Explanation {
	if label == "" {
		label = "un appareil de la maison"
	}
	details := []string{}
	for _, e := range recent {
		if e.Detail != "" && !contains(details, e.Detail) && len(details) < 4 {
			details = append(details, e.Detail)
		}
	}
	facts := strings.Join(details, " ; ")
	switch rule {
	case "pc-affaibli-et-contacts-malveillants":
		return Explanation{
			What:   label + " a tenté de joindre des sites connus pour diffuser des logiciels malveillants, alors que sa protection est coupée (" + facts + ").",
			Why:    "Un ordinateur sans antivirus ou sans pare-feu qui contacte ce genre de sites est souvent déjà infecté : le logiciel malveillant coupe la protection puis appelle son serveur.",
			AtRisk: "Vos fichiers (risque de rançongiciel), vos mots de passe enregistrés, vos comptes bancaires et de messagerie.",
			Risk:   "Critique : à traiter tout de suite.",
			Do: []string{"Débranchez cet ordinateur d'Internet (câble ou Wi-Fi) sans l'éteindre.",
				"Réactivez l'antivirus et lancez une analyse complète.",
				"Depuis un autre appareil, changez le mot de passe de votre messagerie puis de votre banque.",
				"Si l'analyse trouve quelque chose ou si vous avez un doute : faites-vous aider (cybermalveillance.gouv.fr)."},
		}
	case "nouvel-appareil-malveillant":
		return Explanation{
			What:   label + " vient d'apparaître sur votre réseau et a tenté de joindre des sites malveillants (" + facts + ").",
			Why:    "Un appareil neuf qui contacte aussitôt des sites dangereux est soit infecté, soit l'appareil de quelqu'un qui n'a rien à faire sur votre réseau.",
			AtRisk: "Les autres appareils de la maison, que cet appareil peut atteindre.",
			Risk:   "Élevé.",
			Do: []string{"Vérifiez à qui appartient cet appareil (page Appareils : fabricant et adresse).",
				"S'il n'est à personne de la maison : changez le mot de passe Wi-Fi de la box.",
				"S'il est à quelqu'un de la maison : faites-lui analyser l'appareil avec un antivirus."},
		}
	case "contacts-malveillants-répétés":
		return Explanation{
			What:   label + " a tenté plusieurs fois de joindre des sites malveillants ; GHOST a bloqué ces tentatives (" + facts + ").",
			Why:    "Une fois peut être un mauvais lien cliqué ; des tentatives répétées montrent souvent un programme installé qui appelle tout seul.",
			AtRisk: "Les données de cet appareil et vos comptes utilisés dessus.",
			Risk:   "Élevé.",
			Do: []string{"Analysez cet appareil avec un antivirus.",
				"Désinstallez les applications ou extensions de navigateur que vous ne reconnaissez pas.",
				"Si c'est un objet connecté (caméra, prise, TV) : mettez-le à jour ou réinitialisez-le."},
		}
	case "appareil-refusé":
		return Explanation{
			What:   label + " est connecté à votre réseau alors que vous avez indiqué qu'il n'est pas à vous.",
			Why:    "Quelqu'un utilise peut-être votre Wi-Fi sans votre accord.",
			AtRisk: "Votre connexion, les appareils partagés (imprimante, NAS) et ce qui circule sans chiffrement.",
			Risk:   "Élevé.",
			Do: []string{"Changez le mot de passe Wi-Fi de la box (étiquette ou interface de la box).",
				"Vérifiez que le Wi-Fi utilise WPA2 ou WPA3 et que le WPS est désactivé.",
				"Reconnectez ensuite vos propres appareils."},
		}
	case "faille-exposée":
		return Explanation{
			What:   label + " a une faille utilisée par des pirates, et la box l'a rendu accessible depuis Internet (" + facts + ").",
			Why:    "Des robots parcourent Internet en permanence à la recherche de ces appareils : la faille peut être exploitée sans que personne n'entre chez vous.",
			AtRisk: "Cet appareil (caméra, NAS…) et ce qu'il contient, puis le reste du réseau.",
			Risk:   "Critique : à traiter tout de suite.",
			Do: []string{"Fermez la redirection depuis la page Protection (bouton « Fermer »).",
				"Mettez l'appareil à jour depuis son application ou son site.",
				"Désactivez l'UPnP sur la box si vous n'en avez pas besoin."},
		}
	case "port-ouvert":
		return Explanation{
			What:   "La box rend " + label + " accessible depuis Internet (" + facts + ").",
			Why:    "Tout ce qui est visible depuis Internet est essayé par des robots, jour et nuit.",
			AtRisk: "Cet appareil et ce qu'il contient.",
			Risk:   "Élevé.",
			Do: []string{"Si vous n'utilisez pas cet accès à distance : fermez la redirection depuis la page Protection.",
				"Sinon : mettez l'appareil à jour et utilisez un mot de passe long et unique."},
		}
	case "faille-exploitée":
		return Explanation{
			What:   label + " a une faille de sécurité déjà utilisée par des pirates (" + facts + ").",
			Why:    "Cette faille figure sur la liste des failles réellement exploitées : ce n'est pas un risque théorique.",
			AtRisk: "Cet appareil et ce qu'il permet d'atteindre.",
			Risk:   "Élevé.",
			Do: []string{"Faites la mise à jour proposée par le fabricant (application, site ou menu de l'appareil).",
				"Si aucune mise à jour n'existe : remplacez l'appareil ou débranchez-le d'Internet."},
		}
	case "pc-affaibli":
		return Explanation{
			What:   "La protection de " + label + " est coupée (" + facts + ").",
			Why:    "Un antivirus ou un pare-feu qui se coupe seul peut être le signe d'un logiciel malveillant ; sinon, c'est un oubli à corriger.",
			AtRisk: "Les fichiers et les comptes de cet ordinateur.",
			Risk:   "Élevé.",
			Do: []string{"Réactivez la protection depuis la page Mon ordinateur (bouton « Réactiver ») ou dans Sécurité Windows.",
				"Lancez une analyse complète."},
		}
	case "pc-prise-de-contrôle":
		return Explanation{
			What:   "Sur " + label + ", plusieurs signes se suivent : " + facts + ".",
			Why:    "Un nouveau compte administrateur qui apparaît avec un programme lancé au démarrage, des connexions refusées ou des contacts avec des sites malveillants est la façon habituelle dont un pirate s'installe durablement.",
			AtRisk: "Tout l'ordinateur : fichiers, mots de passe enregistrés, comptes en ligne.",
			Risk:   "Critique : à traiter tout de suite.",
			Do: []string{"Débranchez l'ordinateur d'Internet sans l'éteindre.",
				"Si vous n'avez pas créé ce compte : supprimez-le (Paramètres › Comptes) depuis votre propre compte.",
				"Lancez une analyse complète avec l'antivirus.",
				"Depuis un autre appareil, changez les mots de passe de messagerie et de banque ; faites-vous aider (cybermalveillance.gouv.fr)."},
		}
	case "pc-nouvel-administrateur":
		return Explanation{
			What:   "Un nouveau compte administrateur est apparu sur " + label + " (" + facts + ").",
			Why:    "Un administrateur peut tout faire sur l'ordinateur ; un compte que vous n'avez pas créé est souvent laissé par un logiciel malveillant ou une personne qui a pris la main.",
			AtRisk: "Le contrôle complet de l'ordinateur.",
			Risk:   "Élevé.",
			Do: []string{"Si c'est vous ou un proche qui l'avez créé : marquez l'incident comme traité.",
				"Sinon : supprimez ce compte (Paramètres › Comptes) et lancez une analyse antivirus."},
		}
	case "pc-mot-de-passe-attaqué":
		return Explanation{
			What:   "De nombreuses tentatives de connexion ont échoué sur " + label + " (" + facts + ").",
			Why:    "C'est la marque d'un programme qui essaie des mots de passe les uns après les autres.",
			AtRisk: "L'accès complet à cet ordinateur.",
			Risk:   "Élevé.",
			Do: []string{"Désactivez le bureau à distance si vous ne l'utilisez pas.",
				"Utilisez un mot de passe de session long et unique.",
				"Vérifiez qu'aucun port n'est ouvert vers cet ordinateur (page Protection)."},
		}
	}
	return Explanation{What: facts, Risk: "À examiner."}
}
