// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package nis2

import (
	"fmt"
	"strings"
	"time"
)

const missing = "À COMPLÉTER"

func val(s string) string {
	if strings.TrimSpace(s) == "" {
		return missing
	}
	return s
}

func yn(v *bool) string {
	switch {
	case v == nil:
		return missing + " (oui / non)"
	case *v:
		return "oui"
	}
	return "non"
}

// Draft writes the French draft of a report. Missing elements are marked
// "À COMPLÉTER"; the returned count says how many remain.
func Draft(r Register, in Incident, kind string, now time.Time) (string, int, error) {
	var b strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&b, f, a...) }
	head := func(title, to string) {
		w("%s\n%s\n\n", title, strings.Repeat("=", len([]rune(title))))
		w("Destinataire : %s\nEntité : %s\nRéférence interne : %s\nIncident : %s\nDate de prise de connaissance : %s\nRédigé le : %s\n\n",
			val(to), r.Entity, in.ID, val(in.Title), in.AwareAt.Format("2006-01-02 15:04 MST"), now.Format("2006-01-02 15:04 MST"))
	}
	switch kind {
	case EarlyWarning:
		head("Alerte précoce — incident important (NIS2, art. 23, §4, a)", r.Authority)
		w("1. Description sommaire : %s\n", val(in.Description))
		w("2. L'incident est-il suspecté d'être causé par des actes illicites ou malveillants ? %s\n", yn(in.Malicious))
		w("3. L'incident pourrait-il avoir un impact transfrontière ? %s\n", yn(in.CrossBorder))
		w("4. Assistance demandée à l'autorité ou au CSIRT : %s\n", missing+" (oui / non, laquelle)")
	case Notification:
		head("Notification d'incident (NIS2, art. 23, §4, b)", r.Authority)
		w("1. Mise à jour de l'alerte précoce : %s\n", val(in.Description))
		w("2. Évaluation initiale de la gravité et de l'impact : %s\n", val(in.Severity))
		a := Assess(in)
		w("   Critères d'incident important constatés : %s\n", val(strings.Join(a.Met, " ; ")))
		w("3. Indicateurs de compromission : %s\n", val(in.Indicators))
		w("4. Acte malveillant suspecté : %s ; impact transfrontière : %s\n", yn(in.Malicious), yn(in.CrossBorder))
		w("5. Mesures prises : %s\n", val(in.Measures))
	case Final:
		head("Rapport final (NIS2, art. 23, §4, d)", r.Authority)
		if !in.Handled {
			w("ATTENTION : l'incident n'est pas clos. Envoyer un rapport d'avancement à cette échéance, puis le rapport final dans le mois qui suit la fin du traitement (art. 23, §4, e).\n\n")
		}
		w("1. Description détaillée, gravité et impact : %s\n   %s\n", val(in.Description), val(in.Severity))
		w("2. Type de menace ou cause profonde : %s\n", val(in.RootCause))
		w("3. Mesures d'atténuation appliquées et en cours : %s\n", val(in.Measures))
		w("4. Impact transfrontière : %s\n", yn(in.CrossBorder))
	case GDPR:
		head("Notification de violation de données personnelles (RGPD, art. 33)", r.DPA)
		w("1. Nature de la violation, catégories et nombre approximatif de personnes et d'enregistrements concernés : %s\n", val(in.Description))
		w("2. Délégué à la protection des données ou point de contact : %s\n", missing)
		w("3. Conséquences probables : %s\n", val(in.Severity))
		w("4. Mesures prises ou proposées, y compris pour atténuer les effets : %s\n", val(in.Measures))
		w("5. Si la notification intervient après 72 h : motifs du retard : %s\n", missing+" (si applicable)")
		w("Rappel : informer aussi les personnes concernées si le risque pour leurs droits et libertés est élevé (art. 34).\n")
	default:
		return "", 0, fmt.Errorf("nis2: unknown report kind %q", kind)
	}
	w("\nDocument préparé par GHOST à partir du registre d'incidents. À relire et compléter par l'entité avant envoi ; GHOST n'envoie rien lui-même.\n")
	s := b.String()
	return s, strings.Count(s, missing), nil
}
