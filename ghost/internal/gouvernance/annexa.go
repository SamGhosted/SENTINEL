// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package gouvernance

// Control is one control of ISO/IEC 27001:2022 Annex A. Only the number and
// a short French label are given: the standard's text is copyrighted and is
// not reproduced.
type Control struct {
	ID    string `json:"id"`
	Theme string `json:"theme"` // organisationnel, personnes, physique, technologique
	Label string `json:"label"`
}

func c(id, theme, label string) Control { return Control{ID: id, Theme: theme, Label: label} }

// AnnexA lists the 93 controls, in the standard's order.
var AnnexA = []Control{
	c("5.1", "organisationnel", "Politiques de sécurité de l'information"),
	c("5.2", "organisationnel", "Fonctions et responsabilités"),
	c("5.3", "organisationnel", "Séparation des tâches"),
	c("5.4", "organisationnel", "Responsabilités de la direction"),
	c("5.5", "organisationnel", "Relations avec les autorités"),
	c("5.6", "organisationnel", "Relations avec des groupes d'intérêt"),
	c("5.7", "organisationnel", "Renseignement sur les menaces"),
	c("5.8", "organisationnel", "Sécurité dans la gestion de projet"),
	c("5.9", "organisationnel", "Inventaire des informations et actifs"),
	c("5.10", "organisationnel", "Utilisation correcte des informations et actifs"),
	c("5.11", "organisationnel", "Restitution des actifs"),
	c("5.12", "organisationnel", "Classification des informations"),
	c("5.13", "organisationnel", "Marquage des informations"),
	c("5.14", "organisationnel", "Transfert des informations"),
	c("5.15", "organisationnel", "Contrôle d'accès"),
	c("5.16", "organisationnel", "Gestion des identités"),
	c("5.17", "organisationnel", "Informations d'authentification"),
	c("5.18", "organisationnel", "Droits d'accès"),
	c("5.19", "organisationnel", "Sécurité dans les relations avec les fournisseurs"),
	c("5.20", "organisationnel", "Sécurité dans les accords avec les fournisseurs"),
	c("5.21", "organisationnel", "Sécurité de la chaîne d'approvisionnement TIC"),
	c("5.22", "organisationnel", "Surveillance et revue des services des fournisseurs"),
	c("5.23", "organisationnel", "Sécurité des services en nuage"),
	c("5.24", "organisationnel", "Préparation de la gestion des incidents"),
	c("5.25", "organisationnel", "Évaluation des événements de sécurité"),
	c("5.26", "organisationnel", "Réponse aux incidents"),
	c("5.27", "organisationnel", "Tirer des enseignements des incidents"),
	c("5.28", "organisationnel", "Collecte des preuves"),
	c("5.29", "organisationnel", "Sécurité pendant une perturbation"),
	c("5.30", "organisationnel", "Préparation des TIC pour la continuité d'activité"),
	c("5.31", "organisationnel", "Exigences légales, réglementaires et contractuelles"),
	c("5.32", "organisationnel", "Droits de propriété intellectuelle"),
	c("5.33", "organisationnel", "Protection des enregistrements"),
	c("5.34", "organisationnel", "Vie privée et données à caractère personnel"),
	c("5.35", "organisationnel", "Revue indépendante de la sécurité"),
	c("5.36", "organisationnel", "Conformité aux politiques et normes"),
	c("5.37", "organisationnel", "Procédures d'exploitation documentées"),
	c("6.1", "personnes", "Sélection des candidats"),
	c("6.2", "personnes", "Conditions d'embauche"),
	c("6.3", "personnes", "Sensibilisation et formation"),
	c("6.4", "personnes", "Processus disciplinaire"),
	c("6.5", "personnes", "Responsabilités après départ ou changement de poste"),
	c("6.6", "personnes", "Engagements de confidentialité"),
	c("6.7", "personnes", "Travail à distance"),
	c("6.8", "personnes", "Déclaration des événements de sécurité"),
	c("7.1", "physique", "Périmètres de sécurité physique"),
	c("7.2", "physique", "Entrées physiques"),
	c("7.3", "physique", "Sécurisation des bureaux et locaux"),
	c("7.4", "physique", "Surveillance de la sécurité physique"),
	c("7.5", "physique", "Protection contre les menaces physiques et environnementales"),
	c("7.6", "physique", "Travail dans les zones sécurisées"),
	c("7.7", "physique", "Bureau propre et écran vide"),
	c("7.8", "physique", "Emplacement et protection du matériel"),
	c("7.9", "physique", "Sécurité des actifs hors des locaux"),
	c("7.10", "physique", "Supports de stockage"),
	c("7.11", "physique", "Services généraux"),
	c("7.12", "physique", "Sécurité du câblage"),
	c("7.13", "physique", "Maintenance du matériel"),
	c("7.14", "physique", "Mise au rebut ou réutilisation du matériel"),
	c("8.1", "technologique", "Terminaux des utilisateurs"),
	c("8.2", "technologique", "Droits d'accès à privilèges"),
	c("8.3", "technologique", "Restriction d'accès aux informations"),
	c("8.4", "technologique", "Accès au code source"),
	c("8.5", "technologique", "Authentification sécurisée"),
	c("8.6", "technologique", "Dimensionnement"),
	c("8.7", "technologique", "Protection contre les programmes malveillants"),
	c("8.8", "technologique", "Gestion des vulnérabilités techniques"),
	c("8.9", "technologique", "Gestion de la configuration"),
	c("8.10", "technologique", "Suppression des informations"),
	c("8.11", "technologique", "Masquage des données"),
	c("8.12", "technologique", "Prévention des fuites de données"),
	c("8.13", "technologique", "Sauvegarde des informations"),
	c("8.14", "technologique", "Redondance des moyens de traitement"),
	c("8.15", "technologique", "Journalisation"),
	c("8.16", "technologique", "Activités de surveillance"),
	c("8.17", "technologique", "Synchronisation des horloges"),
	c("8.18", "technologique", "Utilitaires à privilèges"),
	c("8.19", "technologique", "Installation de logiciels sur les systèmes en exploitation"),
	c("8.20", "technologique", "Sécurité des réseaux"),
	c("8.21", "technologique", "Sécurité des services réseau"),
	c("8.22", "technologique", "Cloisonnement des réseaux"),
	c("8.23", "technologique", "Filtrage web"),
	c("8.24", "technologique", "Utilisation de la cryptographie"),
	c("8.25", "technologique", "Cycle de développement sécurisé"),
	c("8.26", "technologique", "Exigences de sécurité des applications"),
	c("8.27", "technologique", "Architecture et ingénierie sécurisées"),
	c("8.28", "technologique", "Codage sécurisé"),
	c("8.29", "technologique", "Tests de sécurité en développement et recette"),
	c("8.30", "technologique", "Développement externalisé"),
	c("8.31", "technologique", "Séparation des environnements"),
	c("8.32", "technologique", "Gestion des changements"),
	c("8.33", "technologique", "Informations de test"),
	c("8.34", "technologique", "Protection des systèmes pendant les audits"),
}

// confDomains maps the configuration review's domains to Annex A controls.
var confDomains = map[string][]string{
	"identity":  {"8.2", "8.5", "5.17"},
	"network":   {"8.20", "8.21", "8.22"},
	"logging":   {"8.15", "8.16", "8.17"},
	"hardening": {"8.9", "8.19"},
	"data":      {"8.24", "8.13"},
	"patching":  {"8.8"},
}

// ConfControls returns the Annex A controls a configuration review domain
// supports (used by the mock audit, E26).
func ConfControls(domain string) []string { return append([]string(nil), confDomains[domain]...) }
