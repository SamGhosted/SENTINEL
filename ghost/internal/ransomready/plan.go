// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package ransomready

import (
	"fmt"
	"strings"
	"time"
)

// PlanTemplate writes the model of a disaster recovery plan (Markdown, in
// French), filled with what GHOST knows: the backups read, the latest
// restore test, the priority actions. It completes the security policy
// of the governance module (PSSI); the organisation fills in the rest.
func PlanTemplate(org string, b BackupReport, tests []RestoreTest, r Readiness, now time.Time) string {
	var s strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&s, f, a...); s.WriteByte('\n') }
	w("# Plan de reprise d'activité informatique — %s", org)
	w("")
	w("*Modèle établi par GHOST le %s. À compléter, faire valider par la direction et revoir au moins une fois par an. Il complète la politique de sécurité (PSSI).*", now.UTC().Format("02/01/2006"))
	w("")
	w("## 1. Objet et périmètre")
	w("")
	w("- Activités couvertes : _(à compléter : facturation, production, messagerie…)_")
	w("- Systèmes concernés : _(à compléter)_")
	w("")
	w("## 2. Objectifs de reprise")
	w("")
	w("| Activité | Interruption maximale acceptable (RTO) | Perte de données maximale acceptable (RPO) |")
	w("|---|---|---|")
	w("| _(à compléter)_ | _(ex. 4 h)_ | _(ex. 24 h)_ |")
	w("")
	w("## 3. Rôles et contacts")
	w("")
	w("- Décideur de crise : _(nom, téléphone)_")
	w("- Responsable informatique : _(nom, téléphone)_ ; prestataire : _(société, contrat, téléphone)_")
	w("- Autorités : ANSSI / CERT-FR (cert-fr.cossi@ssi.gouv.fr), CNIL si des données personnelles sont touchées ; assureur cyber : _(contrat)_")
	w("")
	w("## 4. Sauvegardes (état relevé par GHOST)")
	w("")
	if len(b.Checks) == 0 {
		w("Aucune sauvegarde n'a pu être lue : déclarer les solutions de sauvegarde dans GHOST.")
	} else {
		w("| Sauvegarde | Dernière réussite | Copie isolée ou immuable | Chiffrée |")
		w("|---|---|---|---|")
		for _, c := range b.Checks {
			last := "jamais"
			if !c.LastOK.IsZero() {
				last = c.LastOK.Format("02/01/2006 15:04")
			}
			w("| %s (%s) | %s | %s | %s |", c.Name, c.Source, last, c.Isolated, c.Encrypted)
		}
	}
	w("")
	w("## 5. Procédure de reprise après un rançongiciel")
	w("")
	w("1. **Isoler** : couper du réseau les machines touchées, sans les éteindre (préserver les preuves). Les mesures de confinement de GHOST passent par l'approbation (niveau L5).")
	w("2. **Alerter** : décideur de crise, prestataire, assureur ; ouvrir l'incident dans le registre NIS2 de GHOST (alerte précoce sous 24 h).")
	w("3. **Ne pas payer** sans avis des autorités et de l'assureur.")
	w("4. **Identifier** la dernière sauvegarde saine (avant la date de compromission) et vérifier qu'elle n'est pas chiffrée par le programme malveillant.")
	w("5. **Reconstruire** les systèmes depuis des supports sains, changer tous les mots de passe d'administration, puis restaurer les données.")
	w("6. **Vérifier** avec GHOST (nouvelle évaluation) avant la remise en service, puis surveiller de près.")
	w("")
	w("## 6. Tests de restauration")
	w("")
	if len(tests) == 0 {
		w("Aucun test consigné. Planifier un test au moins tous les six mois (NIS2, article 21 c).")
	} else {
		w("| Test | Prévu | Fait | Résultat | Durée |")
		w("|---|---|---|---|---|")
		for _, t := range tests {
			done, res := "—", "—"
			if !t.Done.IsZero() {
				done = t.Done.Format("02/01/2006")
			}
			if t.Success != nil {
				res = map[bool]string{true: "réussi", false: "échec"}[*t.Success]
			}
			w("| %s (%s) | %s | %s | %s | %s |", t.ID, t.Scope, t.Planned.Format("02/01/2006"), done, res, t.Duration.Round(time.Minute))
		}
	}
	w("")
	w("## 7. Actions prioritaires (score de préparation : %d/100)", r.Score)
	w("")
	for _, a := range r.Actions {
		w("- **P%d** — %s", a.Priority, a.Text)
	}
	return s.String()
}
