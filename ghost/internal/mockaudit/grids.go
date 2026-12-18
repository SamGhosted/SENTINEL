// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package mockaudit

import "sort"

// Question of an interview grid.
type Question struct {
	ID       string   `json:"id"`
	Role     string   `json:"role"`
	Text     string   `json:"text"`
	Controls []string `json:"controls"`
	// Expect is what an auditor asks to see.
	Expect string `json:"expect"`
}

func gq(id, role, text, expect string, controls ...string) Question {
	return Question{ID: id, Role: role, Text: text, Controls: controls, Expect: expect}
}

// Roles of the interview grids.
var Roles = []string{"direction", "informatique", "rh", "achats", "services-generaux"}

// Grids are the interview grids by role. Each question names the Annex A
// controls it informs; together they reach the 93 controls.
var Grids = []Question{
	gq("DIR-01", "direction", "La politique de sécurité et les politiques thématiques sont-elles approuvées par la direction, publiées et revues ?", "politique signée, date de revue", "5.1"),
	gq("DIR-02", "direction", "Les rôles et responsabilités de sécurité sont-ils attribués, avec une séparation des tâches incompatibles ?", "organigramme sécurité, fiches de fonction", "5.2", "5.3"),
	gq("DIR-03", "direction", "La direction exige-t-elle l'application des règles de sécurité et suit-elle des indicateurs ?", "comptes rendus de revue de direction", "5.4"),
	gq("DIR-04", "direction", "Les contacts avec les autorités (ANSSI, CNIL, forces de l'ordre) et les groupes spécialisés sont-ils tenus ?", "liste de contacts à jour", "5.5", "5.6"),
	gq("DIR-05", "direction", "Le renseignement sur les menaces est-il collecté et exploité ?", "abonnements, notes de veille", "5.7"),
	gq("DIR-06", "direction", "La sécurité est-elle intégrée à la gestion des projets ?", "jalons sécurité des projets", "5.8"),
	gq("DIR-07", "direction", "Les exigences légales, réglementaires et contractuelles (RGPD, NIS2, propriété intellectuelle) sont-elles identifiées et suivies ?", "registre des exigences, registre RGPD", "5.31", "5.32", "5.34"),
	gq("DIR-08", "direction", "Les enregistrements sont-ils protégés et la sécurité revue de façon indépendante (audit interne) ?", "programme d'audit interne, rapports", "5.33", "5.35", "5.36"),
	gq("DIR-09", "direction", "La continuité d'activité couvre-t-elle la sécurité de l'information et l'informatique ?", "PCA/PRA testés", "5.29", "5.30"),
	gq("DIR-10", "direction", "Les incidents sont-ils gérés selon une procédure (préparation, évaluation, réponse, retour d'expérience, preuves) ?", "procédure, registre des incidents", "5.24", "5.25", "5.26", "5.27", "5.28"),
	gq("IT-01", "informatique", "L'inventaire des actifs est-il tenu avec un propriétaire, des règles d'usage, la restitution et une classification ?", "inventaire, règles de classification", "5.9", "5.10", "5.11", "5.12", "5.13"),
	gq("IT-02", "informatique", "Les transferts d'information sont-ils encadrés (règles, chiffrement, accords) ?", "règles de transfert, configuration de la messagerie", "5.14"),
	gq("IT-03", "informatique", "Le contrôle d'accès, la gestion des identités, l'authentification et les droits sont-ils gérés et revus ?", "procédure d'habilitation, revue des droits", "5.15", "5.16", "5.17", "5.18"),
	gq("IT-04", "informatique", "Les postes et terminaux sont-ils protégés (chiffrement, verrouillage, gestion centralisée) ?", "politique des terminaux, console de gestion", "8.1"),
	gq("IT-05", "informatique", "Les droits privilégiés et l'accès aux informations sont-ils restreints, l'accès au code source contrôlé ?", "liste des administrateurs, bastion", "8.2", "8.3", "8.4"),
	gq("IT-06", "informatique", "L'authentification est-elle sécurisée (MFA, verrouillage) ?", "configuration MFA", "8.5"),
	gq("IT-07", "informatique", "La capacité est-elle surveillée, les logiciels malveillants combattus ?", "supervision, antivirus/EDR", "8.6", "8.7"),
	gq("IT-08", "informatique", "Les vulnérabilités techniques sont-elles gérées et les configurations durcies ?", "rapports de scan, référentiel de durcissement", "8.8", "8.9"),
	gq("IT-09", "informatique", "Les données sont-elles supprimées, masquées et protégées contre les fuites ?", "procédure d'effacement, DLP", "8.10", "8.11", "8.12"),
	gq("IT-10", "informatique", "Les sauvegardes sont-elles faites, isolées et leur restauration testée ? La redondance est-elle prévue ?", "plan de sauvegarde, test de restauration", "8.13", "8.14"),
	gq("IT-11", "informatique", "Les journaux sont-ils produits, centralisés, surveillés et l'heure synchronisée ?", "SIEM, configuration NTP", "8.15", "8.16", "8.17"),
	gq("IT-12", "informatique", "Les utilitaires à privilèges et l'installation de logiciels sont-ils contrôlés ?", "liste blanche, droits d'installation", "8.18", "8.19"),
	gq("IT-13", "informatique", "Les réseaux sont-ils sécurisés, cloisonnés, les services réseau maîtrisés et le filtrage web en place ?", "schéma réseau, règles de pare-feu", "8.20", "8.21", "8.22", "8.23"),
	gq("IT-14", "informatique", "La cryptographie est-elle encadrée (algorithmes, gestion des clés) ?", "politique cryptographique", "8.24"),
	gq("IT-15", "informatique", "Le développement est-il sécurisé (cycle de vie, exigences, architecture, codage, tests, externalisation) ?", "procédure de développement, revues de code", "8.25", "8.26", "8.27", "8.28", "8.29", "8.30"),
	gq("IT-16", "informatique", "Les environnements sont-ils séparés, les changements gérés, les données de test protégées, les audits techniques encadrés ?", "procédure de changement, environnements", "8.31", "8.32", "8.33", "8.34"),
	gq("IT-17", "informatique", "La sécurité des services en nuage est-elle définie (acquisition, usage, sortie) ?", "contrats cloud, configuration", "5.23"),
	gq("IT-18", "informatique", "Les procédures d'exploitation sont-elles documentées et accessibles à ceux qui en ont besoin ?", "procédures d'exploitation à jour", "5.37"),
	gq("RH-01", "rh", "Les candidats sont-ils vérifiés et les contrats comportent-ils des clauses de sécurité ?", "procédure de recrutement, contrat type", "6.1", "6.2"),
	gq("RH-02", "rh", "La sensibilisation et la formation sont-elles suivies, un processus disciplinaire défini ?", "plan de sensibilisation, règlement intérieur", "6.3", "6.4"),
	gq("RH-03", "rh", "Les départs et changements de poste déclenchent-ils le retrait des droits ? Des accords de confidentialité sont-ils signés ?", "procédure de départ, accords signés", "6.5", "6.6"),
	gq("RH-04", "rh", "Le travail à distance est-il encadré et les événements de sécurité signalés par le personnel ?", "politique de télétravail, canal de signalement", "6.7", "6.8"),
	gq("ACH-01", "achats", "Les fournisseurs sont-ils choisis et suivis avec des exigences de sécurité, y compris la chaîne d'approvisionnement informatique ?", "clauses types, évaluations fournisseurs", "5.19", "5.20", "5.21", "5.22"),
	gq("SG-01", "services-generaux", "Les périmètres physiques, les entrées et la sécurité des bureaux sont-ils assurés ?", "contrôle d'accès, registre des visiteurs", "7.1", "7.2", "7.3"),
	gq("SG-02", "services-generaux", "Les locaux sont-ils surveillés et protégés contre les menaces physiques et environnementales ?", "vidéosurveillance, détection incendie", "7.4", "7.5", "7.6"),
	gq("SG-03", "services-generaux", "Le bureau propre, l'emplacement des équipements et les actifs hors site sont-ils encadrés ?", "règles de bureau propre, inventaire nomade", "7.7", "7.8", "7.9"),
	gq("SG-04", "services-generaux", "Les supports, les servitudes, le câblage, la maintenance et la mise au rebut sont-ils maîtrisés ?", "contrats de maintenance, certificats de destruction", "7.10", "7.11", "7.12", "7.13", "7.14"),
}

var (
	questionByID = map[string]Question{}
	gridByRole   = map[string][]Question{}
)

func init() {
	for _, q := range Grids {
		questionByID[q.ID] = q
		gridByRole[q.Role] = append(gridByRole[q.Role], q)
	}
	for _, r := range Roles {
		sort.Slice(gridByRole[r], func(i, j int) bool { return gridByRole[r][i].ID < gridByRole[r][j].ID })
	}
}

// Grid returns the interview grid of a role.
func Grid(role string) []Question { return append([]Question(nil), gridByRole[role]...) }

// NIS2 maps the measures of article 21(2) of directive (EU) 2022/2555 to
// the Annex A controls that cover them (indicative correspondence).
var NIS2 = map[string][]string{
	"21.2.a politiques d'analyse des risques et de sécurité":          {"5.1", "5.2"},
	"21.2.b gestion des incidents":                                    {"5.24", "5.25", "5.26", "5.27"},
	"21.2.c continuité, sauvegardes, gestion de crise":                {"5.29", "5.30", "8.13", "8.14"},
	"21.2.d sécurité de la chaîne d'approvisionnement":                {"5.19", "5.20", "5.21", "5.22"},
	"21.2.e acquisition, développement, maintenance, vulnérabilités":  {"8.8", "8.25", "8.28", "8.32"},
	"21.2.f évaluation de l'efficacité des mesures":                   {"5.35", "5.36"},
	"21.2.g cyberhygiène et formation":                                {"6.3", "8.9"},
	"21.2.h cryptographie et chiffrement":                             {"8.24"},
	"21.2.i ressources humaines, accès, gestion des actifs":           {"5.9", "5.15", "5.18", "6.1", "6.5"},
	"21.2.j authentification multifacteur, communications sécurisées": {"8.5", "5.14"},
}
