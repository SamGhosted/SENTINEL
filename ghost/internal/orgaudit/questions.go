// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package orgaudit

// q builds a question. The references name the ISO/IEC 27001:2022 Annex A
// control and the theme of the ANSSI hygiene guide; no invented numbers.
func q(id, domain string, lvl Level, text, ref, risk, fix string) Question {
	return Question{ID: id, Domain: domain, Level: lvl, Text: text, Refs: []string{ref}, Risk: risk, Remediation: fix}
}

const (
	iso   = "ISO/IEC 27001:2022 Annexe A — "
	anssi = " ; ANSSI — Guide d'hygiène informatique, "
)

var questions = []Question{
	// Gouvernance
	q("ORG-GOV-POLICY", "gouvernance", High, "Une politique de sécurité de l'information écrite, approuvée par la direction et revue au moins une fois par an existe-t-elle ?",
		iso+"5.1 Politiques de sécurité de l'information"+anssi+"thème « Sensibiliser et former »",
		"Sans cadre écrit, les décisions de sécurité dépendent des personnes et ne sont pas tenues dans la durée.",
		"Rédiger une politique courte, la faire signer par la direction, fixer une date de revue annuelle."),
	q("ORG-GOV-ROLES", "gouvernance", High, "Un responsable de la sécurité (RSSI ou référent) est-il nommé, avec du temps et un budget identifiés ?",
		iso+"5.2 Fonctions et responsabilités liées à la sécurité de l'information",
		"Personne n'est chargé de suivre les risques ni de décider en cas d'incident.",
		"Nommer un référent, écrire ses missions et lui réserver un temps défini."),
	q("ORG-GOV-RISK", "gouvernance", Medium, "Une analyse de risques (EBIOS RM, ISO 27005 ou équivalent) a-t-elle été menée et mise à jour depuis moins de deux ans ?",
		"ISO/IEC 27001:2022 §6.1.2 et §8.2 Appréciation des risques ; ISO/IEC 27005 ; ANSSI — méthode EBIOS Risk Manager",
		"Les efforts de sécurité ne portent pas sur ce qui compte le plus pour l'organisation.",
		"Conduire une analyse de risques simple sur les activités essentielles et la tenir à jour."),
	q("ORG-GOV-SUPPLIERS", "gouvernance", Medium, "Les contrats avec les prestataires informatiques et hébergeurs comportent-ils des clauses de sécurité (notification d'incident, réversibilité, audit) ?",
		iso+"5.19 Sécurité de l'information dans les relations avec les fournisseurs"+anssi+"thème « Maîtriser le réseau » (prestataires)",
		"Une faiblesse chez un prestataire devient la vôtre sans que vous en soyez informé.",
		"Ajouter un plan d'assurance sécurité ou des clauses types aux contrats, à commencer par l'infogérance."),
	q("ORG-GOV-PRIVACY", "gouvernance", Medium, "Le registre des traitements de données personnelles (RGPD) est-il tenu et un référent désigné ?",
		iso+"5.34 Protection de la vie privée et des données à caractère personnel",
		"Non-conformité réglementaire et incapacité à notifier une violation dans les 72 heures.",
		"Tenir le registre, désigner un référent ou DPO, documenter la procédure de notification."),
	// Actifs
	q("ORG-ASSET-INVENTORY", "actifs", High, "Un inventaire à jour des postes, serveurs, comptes cloud et applications existe-t-il, avec un propriétaire par élément ?",
		iso+"5.9 Inventaire des informations et autres actifs associés"+anssi+"thème « Connaître le système d'information »",
		"Ce qui n'est pas connu n'est ni mis à jour ni surveillé : c'est l'entrée la plus fréquente des intrusions.",
		"Constituer l'inventaire (outil d'inventaire automatique ou tableur tenu) et le revoir chaque trimestre."),
	q("ORG-ASSET-CLASSIFY", "actifs", Low, "Les informations sont-elles classées selon leur sensibilité (public, interne, confidentiel) ?",
		iso+"5.12 Classification des informations",
		"Les données sensibles ne reçoivent pas une protection plus forte que les autres.",
		"Définir trois niveaux et les appliquer aux partages et répertoires principaux."),
	q("ORG-ASSET-SHADOW", "actifs", Medium, "L'usage de services cloud non validés (partage de fichiers, messageries personnelles) est-il encadré ?",
		iso+"5.23 Sécurité de l'information dans l'utilisation de services en nuage",
		"Des données de l'organisation se trouvent hors de tout contrôle.",
		"Publier la liste des services autorisés et proposer une alternative validée."),
	// Personnes
	q("ORG-HR-AWARENESS", "personnes", High, "Tous les collaborateurs suivent-ils une sensibilisation à la sécurité au moins une fois par an (hameçonnage, mots de passe, signalement) ?",
		iso+"6.3 Sensibilisation, enseignement et formation"+anssi+"thème « Sensibiliser et former »",
		"L'hameçonnage reste la première porte d'entrée ; des personnes non formées ne le reconnaissent pas.",
		"Organiser une session annuelle courte et un rappel à l'arrivée de chaque collaborateur."),
	q("ORG-HR-ONOFF", "personnes", High, "Les droits d'un collaborateur qui part sont-ils retirés le jour même, selon une procédure écrite ?",
		iso+"6.5 Responsabilités consécutivement à la fin ou à la modification du contrat de travail ; 5.18 Droits d'accès",
		"Des comptes d'anciens collaborateurs restent actifs et utilisables.",
		"Écrire une liste de départ (comptes, badges, matériel) déclenchée par les RH."),
	q("ORG-HR-CHARTER", "personnes", Low, "Une charte informatique est-elle signée par les utilisateurs ?",
		iso+"5.10 Utilisation correcte des informations et autres actifs associés",
		"Les règles d'usage ne sont pas opposables.",
		"Rédiger une charte, l'annexer au règlement intérieur et la faire signer."),
	// Accès
	q("ORG-IAM-MFA", "accès", Critical, "L'authentification multifacteur est-elle imposée pour la messagerie, les accès distants et tous les comptes d'administration ?",
		iso+"8.5 Authentification sécurisée"+anssi+"thème « Authentifier et contrôler les accès »",
		"Un mot de passe volé suffit à prendre le contrôle de la messagerie ou de l'administration.",
		"Activer la MFA sur la messagerie, le VPN et les consoles d'administration, en priorité les comptes à privilèges."),
	q("ORG-IAM-PRIV", "accès", High, "Les administrateurs utilisent-ils des comptes dédiés à l'administration, distincts de leur compte de travail courant ?",
		iso+"8.2 Droits d'accès à privilèges"+anssi+"thème « Authentifier et contrôler les accès » (comptes d'administration)",
		"Un poste compromis en navigation ou messagerie donne directement les droits d'administration.",
		"Créer des comptes d'administration nominatifs séparés, sans messagerie ni navigation."),
	q("ORG-IAM-REVIEW", "accès", Medium, "Les droits d'accès sont-ils revus au moins une fois par an par les responsables métier ?",
		iso+"5.18 Droits d'accès",
		"Les droits s'accumulent au fil des changements de poste.",
		"Faire valider chaque année la liste des accès par les responsables."),
	q("ORG-IAM-PASSWORD", "accès", Medium, "Une politique de mots de passe (longueur, gestionnaire de mots de passe, pas de réutilisation) est-elle définie et outillée ?",
		iso+"5.17 Informations d'authentification"+anssi+"thème « Authentifier et contrôler les accès »",
		"Mots de passe faibles ou réutilisés, faciles à deviner ou à réemployer après une fuite.",
		"Fournir un gestionnaire de mots de passe et fixer une longueur minimale de 12 caractères."),
	// Exploitation
	q("ORG-OPS-PATCH", "exploitation", Critical, "Les correctifs de sécurité sont-ils appliqués selon un délai défini (par exemple 15 jours, 72 heures pour une faiblesse critique exploitée) ?",
		iso+"8.8 Gestion des vulnérabilités techniques"+anssi+"thème « Maintenir le système d'information à jour »",
		"Les faiblesses connues et publiées sont la voie d'intrusion la plus courante.",
		"Fixer et suivre des délais de mise à jour, avec un inventaire des versions."),
	q("ORG-OPS-OBSOLETE", "exploitation", High, "Les systèmes et logiciels qui ne reçoivent plus de correctifs sont-ils recensés et isolés ou remplacés ?",
		iso+"8.8 Gestion des vulnérabilités techniques"+anssi+"thème « Maintenir le système d'information à jour »",
		"Un système obsolète reste vulnérable sans correction possible.",
		"Lister les systèmes en fin de support, planifier leur remplacement, les isoler d'ici là."),
	q("ORG-OPS-ANTIMALWARE", "exploitation", High, "Tous les postes et serveurs disposent-ils d'une protection contre les logiciels malveillants supervisée (EDR ou antivirus géré) ?",
		iso+"8.7 Protection contre les programmes malveillants",
		"Un logiciel malveillant s'installe sans alerte.",
		"Déployer une solution gérée centralement et vérifier chaque mois la couverture."),
	q("ORG-OPS-CHANGE", "exploitation", Low, "Les changements en production sont-ils tracés et validés ?",
		iso+"8.32 Gestion des changements",
		"Une modification non maîtrisée ouvre une faiblesse ou une panne.",
		"Tenir un registre des changements et une validation à deux personnes pour les plus sensibles."),
	q("ORG-OPS-HARDEN", "exploitation", Medium, "Des configurations de référence (durcissement) sont-elles définies pour les postes et serveurs ?",
		iso+"8.9 Gestion de la configuration"+anssi+"thème « Sécuriser les postes »",
		"Chaque machine est configurée différemment, avec des réglages par défaut faibles.",
		"Adopter les guides CIS ou ANSSI et vérifier l'écart avec « ghostd confaudit »."),
	// Réseau
	q("ORG-NET-SEGMENT", "réseau", High, "Le réseau est-il cloisonné (postes, serveurs, administration, invités, équipements industriels ou IoT) ?",
		iso+"8.22 Cloisonnement des réseaux"+anssi+"thème « Sécuriser le réseau »",
		"Une machine compromise peut atteindre tout le reste du réseau.",
		"Séparer au minimum les invités, les postes, les serveurs et l'administration."),
	q("ORG-NET-REMOTE", "réseau", High, "Les accès distants passent-ils uniquement par un VPN ou une passerelle avec MFA, sans service d'administration exposé sur Internet ?",
		iso+"8.20 Sécurité des réseaux ; 6.7 Travail à distance"+anssi+"thème « Sécuriser l'administration »",
		"Un service d'administration exposé est attaqué en permanence depuis Internet.",
		"Fermer RDP/SSH sur Internet et passer par un VPN avec MFA."),
	q("ORG-NET-WIFI", "réseau", Low, "Le Wi-Fi interne est-il protégé (WPA2/WPA3 Entreprise ou clé forte changée régulièrement) et séparé du Wi-Fi invités ?",
		iso+"8.20 Sécurité des réseaux"+anssi+"thème « Sécuriser le réseau »",
		"Une personne à proximité entre sur le réseau interne.",
		"Séparer le Wi-Fi invités et utiliser WPA2/WPA3 Entreprise pour le réseau interne."),
	// Données
	q("ORG-DATA-BACKUP", "données", Critical, "Des sauvegardes sont-elles faites régulièrement, avec au moins une copie hors ligne ou non modifiable, et une restauration testée dans l'année ?",
		iso+"8.13 Sauvegarde des informations"+anssi+"thème « Organiser la réaction en cas d'incident » (sauvegardes)",
		"Un rançongiciel chiffre aussi les sauvegardes accessibles : l'activité ne peut pas repartir.",
		"Appliquer la règle 3-2-1 avec une copie hors ligne, et tester une restauration chaque année."),
	q("ORG-DATA-CRYPTO", "données", Medium, "Les disques des ordinateurs portables et les supports amovibles sont-ils chiffrés ?",
		iso+"8.24 Utilisation de la cryptographie ; 7.9 Sécurité des actifs hors des locaux"+anssi+"thème « Sécuriser les postes »",
		"La perte ou le vol d'un portable expose ses données.",
		"Activer BitLocker, FileVault ou LUKS sur tous les portables."),
	// Journalisation et incidents
	q("ORG-LOG-CENTRAL", "détection", High, "Les journaux des systèmes importants sont-ils centralisés, conservés (6 mois minimum conseillés) et consultés ?",
		iso+"8.15 Journalisation ; 8.16 Activités de surveillance"+anssi+"thème « Superviser, auditer, réagir »",
		"Une intrusion passe inaperçue et ne peut pas être reconstituée.",
		"Centraliser les journaux (GHOST Blue ou SIEM) et définir les alertes prioritaires."),
	q("ORG-INC-PLAN", "incidents", High, "Une procédure de gestion d'incident existe-t-elle (qui alerter, qui décide, contacts externes, notification CNIL) et a-t-elle été exercée ?",
		iso+"5.24 Planification et préparation de la gestion des incidents ; 5.26 Réponse aux incidents"+anssi+"thème « Organiser la réaction en cas d'incident »",
		"En cas d'incident, les premières heures sont perdues et des preuves détruites.",
		"Écrire une fiche réflexe d'une page et faire un exercice sur table par an."),
	q("ORG-INC-REPORT", "incidents", Medium, "Les collaborateurs savent-ils comment signaler un incident ou un message suspect ?",
		iso+"6.8 Déclaration des événements de sécurité de l'information",
		"Les signaux faibles ne remontent pas.",
		"Créer une adresse ou un bouton de signalement et le faire connaître."),
	// Continuité
	q("ORG-BCP-PLAN", "continuité", High, "Un plan de continuité ou de reprise d'activité informatique, avec des objectifs de durée d'interruption, est-il écrit et testé ?",
		iso+"5.30 Préparation des TIC pour la continuité d'activité",
		"Après un sinistre, la reprise est improvisée et beaucoup plus longue.",
		"Définir les durées d'interruption acceptables par activité et tester la reprise des systèmes essentiels."),
	// Physique
	q("ORG-PHYS-ACCESS", "physique", Low, "L'accès aux locaux techniques (salle serveur, baies réseau) est-il restreint et tracé ?",
		iso+"7.2 Entrée physique ; 7.3 Sécurisation des bureaux, des salles et des installations",
		"Une personne non autorisée accède directement aux équipements.",
		"Fermer à clé les locaux techniques et tenir la liste des personnes autorisées."),
	// Développement
	q("ORG-DEV-SECURE", "développement", Medium, "Si l'organisation développe des logiciels : des pratiques de développement sécurisé (revue de code, analyse des dépendances, secrets hors du code) sont-elles appliquées ?",
		iso+"8.25 Cycle de développement sécurisé ; 8.28 Codage sécurisé",
		"Des faiblesses ou des secrets se retrouvent en production.",
		"Ajouter revue de code, analyse des dépendances et détection de secrets dans l'intégration continue."),
}
