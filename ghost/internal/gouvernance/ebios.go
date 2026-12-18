// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package gouvernance

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/confaudit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
	"github.com/SamGhosted/SENTINEL/ghost/internal/orgaudit"
)

// Phases of an EBIOS RM operational scenario (workshop 4).
const (
	Know    = "Connaître" // reconnaissance of the target
	Enter   = "Rentrer"   // initial access
	Find    = "Trouver"   // discovery and propagation inside
	Exploit = "Exploiter" // reach the business asset, act, last
)

var phaseOrder = []string{Know, Enter, Find, Exploit}

// The words are matched on the rule identifier; the first entry that
// matches wins: information disclosure first, then from the deepest phase.
var phaseWords = []struct {
	phase string
	words []string
}{
	{Know, []string{"SERVER-VERSION", "BANNER", "LOOKALIKE", "DISCLOSURE"}},
	{Exploit, []string{"BACKUP", "BCP", "LOG", "AUDITD", "AUDIT-POLICY", "ANTIMALWARE", "DEFENDER", "BITLOCKER", "CRYPTO", "INC-", "CLOUDTRAIL", "GUARDDUTY", "ACTIVITY-LOG", "EBS-ENCRYPTION", "KEYVAULT"}},
	{Find, []string{"AD-", "KERBER", "ASREP", "DELEGATION", "LAPS", "PRIV", "UID0", "SUDO", "LOCAL-ADMINS", "SEGMENT", "NTLM", "LDAP", "SMB", "LSA", "IAM-REVIEW", "HR-ONOFF", "OWNERS", "ASLR"}},
	{Enter, []string{"SSH", "PASSWORD", "PASS-", "EMPTY-PASSWORD", "MFA", "REMOTE", "RDP", "ADMIN-OPEN", "TLS", "CERT", "HDR", "WEB", "PUBLIC", "MAIL-", "ZAP", "NUCLEI", "TRIVY", "PATCH", "UPDATES", "OBSOLETE", "AWARENESS", "FIREWALL", "WIFI", "INSECURE-SERVICES", "SUPPLIERS"}},
}

// PhaseOf places a finding in an operational scenario phase.
func PhaseOf(f finding.Finding) string {
	r := strings.ToUpper(f.Rule)
	for _, p := range phaseWords {
		for _, w := range p.words {
			if strings.Contains(r, w) {
				return p.phase
			}
		}
	}
	return Know
}

// titleFR gives the plain-French title of a finding when GHOST knows it.
func titleFR(f finding.Finding) string {
	if f.Engine == confaudit.Engine {
		for _, c := range confaudit.Checks("") {
			if c.ID == f.Rule {
				return c.TitleFR
			}
		}
	}
	if q, ok := orgaudit.Lookup(f.Rule); ok && f.Engine == orgaudit.Engine {
		return q.Title
	}
	return f.Title
}

// riskSources is a starting catalogue for an SME (workshop 2), to be rated
// and completed by the participants.
var riskSources = []struct{ source, aim string }{
	{"Groupe cybercriminel (rançongiciel)", "chiffrer les données et extorquer une rançon ; revendre les données volées"},
	{"Fraudeur", "détourner un virement (faux fournisseur, faux dirigeant) ; usurper l'identité de l'organisation"},
	{"Concurrent peu scrupuleux", "obtenir des informations commerciales ou techniques"},
	{"Collaborateur ou ancien collaborateur malveillant", "nuire, se venger, emporter des données"},
	{"Hacktiviste", "défigurer le site, perturber le service, nuire à l'image"},
	{"Prestataire ou éditeur compromis", "servir de point d'entrée vers ses clients (chaîne d'approvisionnement)"},
	{"Attaquant opportuniste", "exploiter n'importe quelle faiblesse exposée sur Internet, sans cible particulière"},
}

// EBIOS writes the inputs of the five workshops. It prepares, it does not
// decide: values, feared events, gravity and likelihood are the
// participants' decisions.
func EBIOS(organisation string, org *orgaudit.Report, findings []finding.Finding, now time.Time) string {
	var b strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&b, f, a...) }
	todo := "**À COMPLÉTER en atelier**"
	w("# EBIOS Risk Manager — dossier de préparation des ateliers\n\nOrganisation : %s. Préparé par GHOST le %s à partir des audits.\n\n", cell(organisation), now.Format("2006-01-02"))
	w("Ce dossier **prépare** les ateliers de la méthode EBIOS Risk Manager (ANSSI) ; il ne les remplace pas. Les valeurs métier, les événements redoutés, la gravité et la vraisemblance sont décidés par les participants (direction, métiers, informatique). L'apport de GHOST : un socle et des scénarios fondés sur des **faiblesses réellement constatées**, chacune référencée.\n\n")

	// Workshop 1
	w("## Atelier 1 — Cadrage et socle de sécurité\n\n")
	w("Missions et valeurs métier : %s (exemples : facturation, production, relation client, données clients).\n\n", todo)
	w("Événements redoutés (par valeur métier, avec leur gravité G1 à G4) : %s.\n\n", todo)
	targets := map[string]bool{}
	for _, f := range findings {
		targets[f.Target] = true
	}
	if len(targets) > 0 {
		var t []string
		for x := range targets {
			t = append(t, x)
		}
		sort.Strings(t)
		w("Biens supports observés par GHOST (à rattacher aux valeurs métier) : %s.\n\n", "`"+strings.Join(t, "`, `")+"`")
	}
	w("**Écarts au socle de sécurité** (ISO/IEC 27001, guide d'hygiène de l'ANSSI, guides CIS) :\n\n")
	n := 0
	if org != nil {
		for _, r := range org.Results {
			if r.Gap {
				n++
				w("- %s (%s, réponse : %s) — %s\n", cell(r.Title), r.ID, r.Answer, cell(strings.Join(r.Refs, " ; ")))
			}
		}
	}
	for _, f := range findings {
		if f.Engine != orgaudit.Engine && (f.Severity == finding.High || f.Severity == finding.Medium) {
			n++
			w("- %s — `%s` sur `%s` (gravité %s)\n", cell(titleFR(f)), f.Rule, f.Target, f.Severity)
		}
	}
	if n == 0 {
		w("- aucun écart connu (vérifier qu'une revue organisationnelle et une revue de configuration ont bien été faites)\n")
	}

	// Workshop 2
	w("\n## Atelier 2 — Sources de risque et objectifs visés\n\nCatalogue de départ pour une PME, à évaluer (motivation, ressources, activité) et à compléter :\n\n| Source de risque | Objectif visé | Pertinence (à décider) |\n|---|---|---|\n")
	for _, s := range riskSources {
		w("| %s | %s | |\n", s.source, s.aim)
	}

	// Workshop 3
	w("\n## Atelier 3 — Écosystème et scénarios stratégiques\n\nParties prenantes à cartographier (dépendance, pénétration, maturité, confiance) : prestataire informatique ou infogéreur, hébergeur et services en nuage, éditeurs de logiciels, banque, clients et fournisseurs connectés. %s\n\n", todo)
	if org != nil {
		for _, r := range org.Results {
			if r.ID == "ORG-GOV-SUPPLIERS" && r.Gap {
				w("Constat : les contrats des prestataires ne comportent pas toutes les clauses de sécurité attendues. Les parties prenantes informatiques sont donc à considérer comme des points d'entrée plausibles.\n\n")
			}
		}
	}

	// Workshop 4
	w("## Atelier 4 — Scénarios opérationnels\n\nLes faiblesses constatées, rangées selon les phases d'un scénario opérationnel. Une phase couverte par plusieurs faiblesses élevées et confirmées rend le scénario **plus vraisemblable** ; la cotation V1 à V4 reste décidée en atelier.\n\n")
	by := map[string][]finding.Finding{}
	for _, f := range findings {
		by[PhaseOf(f)] = append(by[PhaseOf(f)], f)
	}
	for _, p := range phaseOrder {
		fs := by[p]
		high := 0
		for _, f := range fs {
			if f.Severity == finding.High && f.Confidence == finding.Confirmed {
				high++
			}
		}
		hint := "aucune faiblesse constatée : la phase repose sur d'autres hypothèses"
		switch {
		case high >= 2:
			hint = "plusieurs faiblesses élevées confirmées : phase très facilitée"
		case high == 1 || len(fs) >= 3:
			hint = "faiblesses constatées : phase facilitée"
		case len(fs) > 0:
			hint = "quelques faiblesses mineures"
		}
		w("### %s — %s\n\n", p, hint)
		for _, f := range fs {
			w("- %s — `%s` sur `%s` (gravité %s, confiance %s, preuve `%s`)\n", cell(titleFR(f)), f.Rule, f.Target, f.Severity, f.Confidence, f.Evidence.Ref)
		}
		if len(fs) > 0 {
			w("\n")
		}
	}

	// Workshop 5
	w("## Atelier 5 — Traitement du risque\n\nMesures issues des faiblesses, par priorité (la correction détaillée de chacune figure dans le rapport d'évaluation) :\n\n| Priorité | Mesure | Phase coupée |\n|---|---|---|\n")
	fs := append([]finding.Finding(nil), findings...)
	finding.Sort(fs)
	for _, f := range fs {
		if f.Severity == finding.Info {
			continue
		}
		p := map[finding.Severity]string{finding.High: "P1 (30 jours)", finding.Medium: "P2 (90 jours)", finding.Low: "P3 (6 mois)"}[f.Severity]
		w("| %s | %s (`%s`, `%s`) | %s |\n", p, cell(titleFR(f)), f.Rule, f.Target, PhaseOf(f))
	}
	w("\nRisques résiduels, décision d'acceptation et suivi : %s (signature de la direction).\n", todo)
	return b.String()
}
