// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package console

// Brief is the plain-language card shown before an action is launched: what
// it targets, its scope, what will happen, its risk, the approvals it needs
// and what comes out. Target and Scope may name a parameter as {name}: the
// interface replaces it with the value typed.
type Brief struct {
	Target   string `json:"target"`
	Scope    string `json:"scope"`
	Effect   string `json:"effect"`
	Risk     string `json:"risk"` // aucun, faible, modéré, élevé
	RiskWhy  string `json:"risk_why"`
	Approval string `json:"approval"`
	Expect   string `json:"expect"`
}

const noApproval = "Aucune : l'action est journalisée à votre nom avant de commencer."

var briefs = map[string]Brief{
	"trust.ca.init": {Target: "Le serveur GHOST", Scope: "Domaines {domains}, réseaux {ranges}",
		Effect: "Crée l'autorité qui signera les certificats de la console et des agents. Rien n'est envoyé sur le réseau.",
		Risk:   "faible", RiskWhy: "À faire une seule fois : une nouvelle autorité oblige à réinstaller les agents.", Approval: "Administrateur. " + noApproval,
		Expect: "Une autorité interne prête ; étape suivante : « Émettre le certificat de la console »."},
	"trust.ca.issue": {Target: "La console", Scope: "Noms et adresses {names}",
		Effect: "Émet un certificat de 90 jours pour la console.", Risk: "faible", RiskWhy: "Le certificat ne sert qu'après un redémarrage de la console.",
		Approval: "Administrateur. " + noApproval, Expect: "Un certificat et sa clé dans l'espace de la console."},
	"bases.update": {Target: "Les bases de vulnérabilités de la console", Scope: "Téléchargement depuis Internet",
		Effect: "Télécharge et vérifie les bases (éditeur signé, sinon sources officielles CISA, EPSS, OSV) ; une base invalide est refusée et l'ancienne est gardée.", Risk: "aucun", RiskWhy: "Aucune machine de votre réseau n'est contactée.",
		Approval: "Analyste ou administrateur. " + noApproval, Expect: "Des bases à jour : les vulnérabilités sont recalculées."},
	"bases.cve": {Target: "Les paquets {packages}", Scope: "Interrogation de la base publique OSV",
		Effect: "Recherche les vulnérabilités connues de ces paquets.", Risk: "aucun", RiskWhy: "Seuls les noms des paquets partent vers OSV ; aucune machine n'est contactée.",
		Approval: noApproval, Expect: "Un jeu de données utilisé par l'évaluation du réseau."},
	"bases.distro": {Target: "La distribution {ecosystem}", Scope: "Téléchargement depuis Internet",
		Effect: "Télécharge la liste des vulnérabilités connues de cette distribution (quelques minutes).", Risk: "aucun", RiskWhy: "Aucune machine de votre réseau n'est contactée.",
		Approval: "Administrateur. " + noApproval, Expect: "La page Vulnérabilités se remplit pour les machines relevées."},
	"assess": {Target: "Le réseau {range}", Scope: "Uniquement dans les réseaux confirmés par un administrateur ; ports {ports}",
		Effect: "GHOST cherche les machines présentes, leurs services ouverts et leurs versions. Il ne se connecte à aucun compte et ne modifie rien.",
		Risk:   "faible", RiskWhy: "Des connexions sont ouvertes vers les machines : un équipement très ancien ou fragile peut réagir ; un pare-feu peut le signaler.",
		Approval: noApproval, Expect: "Les machines dans Parc, les services dans Surface exposée, les constats dans Résultats (quelques minutes pour un /24)."},
	"autorun.prepare": {Target: "{targets}", Scope: "Mandat {mandate} déclaré par « ghost-perimetre » ; ports {ports}",
		Effect: "Prépare les contrôles web (en-têtes, fichiers exposés, pages d'administration). Rien n'est lancé à cette étape.",
		Risk:   "aucun", RiskWhy: "Cette étape prépare seulement les demandes.",
		Approval: "Chaque demande devra être approuvée ensuite par un approbateur du mandat.", Expect: "Des demandes en attente : étape suivante « Voir les demandes en attente »."},
	"approval.present": {Target: "Les demandes en attente", Scope: "Lecture seule", Effect: "Affiche exactement ce que chaque demande fera.",
		Risk: "aucun", RiskWhy: "Rien n'est exécuté.", Approval: noApproval, Expect: "Le détail des demandes, à lire avant d'approuver."},
	"approval.approve": {Target: "Toutes les demandes en attente", Scope: "Les demandes déjà présentées",
		Effect: "Votre approbation est signée à votre nom. Rien n'est encore lancé.", Risk: "modéré",
		RiskWhy:  "Une demande approuvée pourra être exécutée : lisez-les d'abord avec « Voir les demandes en attente ».",
		Approval: "Vous êtes l'approbateur. GHOST n'approuve jamais à la place de quelqu'un.", Expect: "Les demandes passent à « approuvées » ; étape suivante « Lancer les contrôles approuvés »."},
	"autorun.resume": {Target: "Les machines des demandes approuvées", Scope: "Mandat {mandate}",
		Effect: "Exécute les contrôles approuvés, tels qu'approuvés. Le démon revérifie mandat, dates et approbations avant chaque contrôle.",
		Risk:   "modéré", RiskWhy: "Des requêtes web sont envoyées aux sites visés, sans rien modifier ni lire de données réelles ; elles peuvent apparaître dans leurs journaux.",
		Approval: "Les approbations déjà données ; sans elles, rien ne part.", Expect: "Les constats arrivent dans Résultats › Constats."},
	"vault.add": {Target: "Accès {id} ({kind})", Scope: "Réseaux {scope}",
		Effect: "Enregistre un compte en lecture seule dans le coffre chiffré. Le secret n'est ni affiché ni journalisé.",
		Risk:   "faible", RiskWhy: "Donnez un compte en lecture seule : GHOST ne s'en sert que pour relever les machines de ces réseaux.",
		Approval: "Administrateur. " + noApproval, Expect: "L'accès apparaît dans « Lister les accès du coffre »."},
	"vault.del": {Target: "L'accès {id}", Scope: "Le coffre de ce serveur",
		Effect: "Supprime l'accès et son secret chiffré. Les machines qu'il couvrait ne seront plus relevées avec lui.", Risk: "faible",
		RiskWhy:  "Rien n'est changé sur les machines ; il faudra réenregistrer l'accès pour les relever de nouveau.",
		Approval: "Administrateur. " + noApproval, Expect: "« … supprimé » ; l'accès disparaît de « Lister les accès du coffre »."},
	"vault.list": {Target: "Le coffre", Scope: "Lecture seule", Effect: "Liste les noms, types et portées des accès ; jamais les secrets.",
		Risk: "aucun", RiskWhy: "Rien n'est modifié.", Approval: noApproval, Expect: "La liste des accès."},
	"collect.run": {Target: "Les machines du Parc couvertes par un accès du coffre", Scope: "Réseaux de chaque accès",
		Effect: "Se connecte en lecture seule (SSH, WinRM, SNMPv3…) pour relever les paquets et la configuration. Chaque connexion est journalisée avant d'être ouverte.",
		Risk:   "faible", RiskWhy: "Lecture seule ; les connexions apparaissent dans les journaux des machines.",
		Approval: noApproval, Expect: "Les vulnérabilités de chaque machine dans Résultats › Vulnérabilités ; un bilan machine par machine."},
	"listen.run": {Target: "L'interface {iface}", Scope: "Le segment réseau local, pendant {duration}",
		Effect: "Écoute seulement : aucune trame n'est envoyée.", Risk: "aucun", RiskWhy: "Rien n'est envoyé sur le réseau.",
		Approval: noApproval, Expect: "Les machines entendues dans Parc."},
	"agent.install": {Target: "Le service {upstream}", Scope: "La machine où vous lancerez la commande",
		Effect: "Crée l'agent {id}, publie sa politique de protection et donne la commande d'installation à copier sur la machine protégée.",
		Risk:   "modéré", RiskWhy: "Une fois installé, l'agent filtre le trafic de ce service : une règle trop stricte peut bloquer des visiteurs légitimes.",
		Approval: "Administrateur. " + noApproval, Expect: "Une commande à lancer sur la machine protégée ; l'agent apparaît « en ligne » dans Administration › Agents."},
}

func init() {
	for i := range Actions {
		if b, ok := briefs[Actions[i].ID]; ok {
			b := b
			Actions[i].Brief = &b
		}
	}
}
