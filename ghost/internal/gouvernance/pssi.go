// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package gouvernance

import (
	"fmt"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/orgaudit"
)

// rule is one commitment of the policy, checked by organisational questions.
type rule struct {
	text      string
	questions []string
}

type section struct {
	title string
	refs  string // Annex A controls and ANSSI theme, for the reader
	rules []rule
}

var pssiSections = []section{
	{"Gouvernance et responsabilités", "ISO 27001 A.5.1 à 5.4 ; ANSSI : sensibiliser et former", []rule{
		{"La présente politique est approuvée par la direction, diffusée à tous et revue au moins une fois par an.", []string{"ORG-GOV-POLICY"}},
		{"Un responsable de la sécurité des systèmes d'information est nommé ; ses missions, son temps et son budget sont définis.", []string{"ORG-GOV-ROLES"}},
		{"Une analyse de risques (méthode EBIOS Risk Manager ou ISO/IEC 27005) est conduite et mise à jour au moins tous les deux ans et à chaque changement important.", []string{"ORG-GOV-RISK"}},
	}},
	{"Conformité", "ISO 27001 A.5.31, 5.34 ; RGPD ; NIS2", []rule{
		{"Les obligations légales applicables (RGPD, NIS2 le cas échéant, contrats) sont recensées et suivies.", nil},
		{"Le registre des traitements de données personnelles est tenu et un référent est désigné.", []string{"ORG-GOV-PRIVACY"}},
	}},
	{"Gestion des actifs et des informations", "ISO 27001 A.5.9 à 5.14, 5.23 ; ANSSI : connaître le système d'information", []rule{
		{"Un inventaire à jour des postes, serveurs, comptes cloud et applications est tenu, avec un propriétaire pour chacun.", []string{"ORG-ASSET-INVENTORY"}},
		{"Les informations sont classées (public, interne, confidentiel) et protégées selon leur classe.", []string{"ORG-ASSET-CLASSIFY"}},
		{"Seuls les services en nuage validés sont utilisés pour les données de l'organisation.", []string{"ORG-ASSET-SHADOW"}},
	}},
	{"Ressources humaines", "ISO 27001 A.6.1 à 6.8", []rule{
		{"Chaque collaborateur signe la charte informatique et suit une sensibilisation à son arrivée puis chaque année.", []string{"ORG-HR-CHARTER", "ORG-HR-AWARENESS"}},
		{"Les accès d'une personne qui part sont retirés le jour de son départ, selon une procédure écrite.", []string{"ORG-HR-ONOFF"}},
		{"Chacun sait comment signaler un incident ou un message suspect.", []string{"ORG-INC-REPORT"}},
	}},
	{"Contrôle d'accès", "ISO 27001 A.5.15 à 5.18, 8.2, 8.5 ; ANSSI : authentifier et contrôler les accès", []rule{
		{"L'authentification multifacteur est obligatoire pour la messagerie, les accès distants et tous les comptes d'administration.", []string{"ORG-IAM-MFA"}},
		{"Les administrateurs utilisent des comptes dédiés à l'administration, distincts de leur compte courant.", []string{"ORG-IAM-PRIV"}},
		{"Les mots de passe font au moins 12 caractères, sont uniques, et un gestionnaire de mots de passe est fourni.", []string{"ORG-IAM-PASSWORD"}},
		{"Les droits d'accès sont revus au moins une fois par an par les responsables.", []string{"ORG-IAM-REVIEW"}},
	}},
	{"Exploitation", "ISO 27001 A.8.7 à 8.9, 8.32 ; ANSSI : maintenir le système à jour", []rule{
		{"Les correctifs de sécurité sont appliqués sous 15 jours, et sous 72 heures pour une faiblesse critique activement exploitée.", []string{"ORG-OPS-PATCH"}},
		{"Les systèmes qui ne reçoivent plus de correctifs sont recensés, isolés puis remplacés.", []string{"ORG-OPS-OBSOLETE"}},
		{"Tous les postes et serveurs disposent d'une protection supervisée contre les programmes malveillants.", []string{"ORG-OPS-ANTIMALWARE"}},
		{"Des configurations de référence (guides CIS ou ANSSI) sont appliquées et vérifiées.", []string{"ORG-OPS-HARDEN"}},
		{"Les changements en production sont tracés et validés.", []string{"ORG-OPS-CHANGE"}},
	}},
	{"Réseau", "ISO 27001 A.8.20 à 8.22, 6.7 ; ANSSI : sécuriser le réseau", []rule{
		{"Le réseau est cloisonné : postes, serveurs, administration et invités sont séparés.", []string{"ORG-NET-SEGMENT"}},
		{"Les accès distants passent par un VPN avec authentification multifacteur ; aucun service d'administration n'est exposé sur Internet.", []string{"ORG-NET-REMOTE"}},
		{"Le Wi-Fi interne est protégé et séparé du Wi-Fi des invités.", []string{"ORG-NET-WIFI"}},
	}},
	{"Protection des données et sauvegardes", "ISO 27001 A.8.13, 8.24 ; ANSSI : sauvegardes", []rule{
		{"Les données sont sauvegardées régulièrement, avec au moins une copie hors ligne ou non modifiable, et une restauration est testée chaque année.", []string{"ORG-DATA-BACKUP"}},
		{"Les disques des ordinateurs portables et les supports amovibles sont chiffrés.", []string{"ORG-DATA-CRYPTO"}},
	}},
	{"Fournisseurs", "ISO 27001 A.5.19 à 5.22", []rule{
		{"Les contrats avec les prestataires informatiques comportent des clauses de sécurité : notification d'incident, réversibilité, droit d'audit.", []string{"ORG-GOV-SUPPLIERS"}},
	}},
	{"Journalisation, détection et incidents", "ISO 27001 A.5.24 à 5.28, 8.15, 8.16 ; ANSSI : superviser, réagir", []rule{
		{"Les journaux des systèmes importants sont centralisés, conservés au moins six mois et consultés.", []string{"ORG-LOG-CENTRAL"}},
		{"Une procédure de gestion d'incident (qui alerter, qui décide, notifications aux autorités dans les délais légaux) est écrite et exercée chaque année.", []string{"ORG-INC-PLAN"}},
	}},
	{"Continuité d'activité", "ISO 27001 A.5.29, 5.30", []rule{
		{"Un plan de continuité et de reprise, avec des durées d'interruption acceptables par activité, est écrit et testé.", []string{"ORG-BCP-PLAN"}},
	}},
	{"Sécurité physique", "ISO 27001 A.7", []rule{
		{"L'accès aux locaux techniques est restreint et tracé.", []string{"ORG-PHYS-ACCESS"}},
	}},
	{"Développement", "ISO 27001 A.8.25 à 8.31", []rule{
		{"Les logiciels développés ou commandés suivent des pratiques de développement sécurisé : revue de code, analyse des dépendances, aucun secret dans le code.", []string{"ORG-DEV-SECURE"}},
	}},
}

// PSSI writes the draft policy. Each commitment is marked "en place",
// "partiellement en place", "à mettre en place" or "à vérifier", from the
// organisational review when one is given.
func PSSI(organisation string, org *orgaudit.Report, now time.Time) string {
	ans := map[string]orgaudit.Result{}
	if org != nil {
		for _, r := range org.Results {
			ans[r.ID] = r
		}
	}
	status := func(qs []string) string {
		if len(qs) == 0 || org == nil {
			return "à vérifier"
		}
		yes, part, unknown, na := 0, 0, 0, 0
		for _, q := range qs {
			switch ans[q].Answer {
			case orgaudit.Yes:
				yes++
			case orgaudit.Partial:
				part++
			case orgaudit.NA:
				na++
			case orgaudit.No:
			default:
				unknown++
			}
		}
		switch {
		case na == len(qs):
			return "sans objet"
		case yes+na == len(qs):
			return "en place"
		case unknown > 0 && yes+part == 0:
			return "à vérifier"
		case yes+part > 0:
			return "partiellement en place"
		}
		return "à mettre en place"
	}
	var b strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&b, f, a...) }
	w("# Politique de sécurité des systèmes d'information (PSSI)\n\n")
	w("| | |\n|---|---|\n| Organisation | %s |\n| Version | 0.1 — brouillon du %s |\n| Statut | **projet à valider par la direction** |\n| Propriétaire | responsable de la sécurité (à nommer) |\n| Revue | annuelle |\n\n", cell(organisation), now.Format("2006-01-02"))
	w("Ce brouillon a été préparé par GHOST à partir de la revue organisationnelle. Chaque engagement indique son état constaté : un engagement « à mettre en place » n'est **pas** respecté aujourd'hui et appelle une action. Une fois validée, la politique s'impose à tous les collaborateurs et prestataires.\n\n")
	w("## 1. Objet et périmètre\n\nCette politique fixe les règles de sécurité de l'information de %s : elle s'applique à tous les systèmes, données, personnes et prestataires qui les utilisent. Elle s'appuie sur l'ISO/IEC 27001:2022 (Annexe A) et sur le guide d'hygiène informatique de l'ANSSI.\n\n", cell(organisation))
	todo := 0
	for i, s := range pssiSections {
		w("## %d. %s\n\n*Références : %s.*\n\n", i+2, s.title, s.refs)
		for _, r := range s.rules {
			st := status(r.questions)
			if st == "à mettre en place" || st == "partiellement en place" || st == "à vérifier" {
				todo++
			}
			w("- %s — *%s*\n", r.text, st)
		}
		w("\n")
	}
	w("## %d. Exceptions et sanctions\n\nToute exception est demandée par écrit, justifiée, limitée dans le temps et approuvée par le responsable de la sécurité. Le non-respect de la politique peut entraîner les mesures prévues au règlement intérieur.\n\n", len(pssiSections)+2)
	w("## %d. Approbation\n\n| Rôle | Nom | Date | Signature |\n|---|---|---|---|\n| Direction | | | |\n| Responsable de la sécurité | | | |\n\n", len(pssiSections)+3)
	w("---\n%d engagement(s) à mettre en place ou à vérifier : ils forment le plan d'action de la politique.\n", todo)
	return b.String()
}
