// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package notify

import "strings"

// Plain is the explanation of an alert for a person who is not a security
// specialist (audit AUD-05): what happened, why it matters, what to do and
// how soon. It is written in advance, rule by rule, and never generated:
// a detection is a hypothesis, so the wording says "possible", never
// "attack confirmed".
type Plain struct {
	What        string `json:"what"`
	Consequence string `json:"consequence"`
	Action      string `json:"action"`
	Urgency     string `json:"urgency"`
}

// explanations is keyed by rule identifier (detect.Builtin and the
// engine's own rules). French, the language of GHOST's users; the
// technical title stays in the message for specialists.
var explanations = map[string]Plain{
	"auth.failures.source": {
		What:        "Une même adresse a raté de nombreuses connexions en peu de temps.",
		Consequence: "Quelqu'un essaie peut-être de deviner des mots de passe.",
		Action:      "Vérifier si cette adresse est connue ; sinon la bloquer et s'assurer que les comptes visés ont des mots de passe solides et la double authentification.",
		Urgency:     "dans la journée",
	},
	"auth.failures.account": {
		What:        "Un même compte a raté de nombreuses connexions en peu de temps.",
		Consequence: "Quelqu'un essaie peut-être de deviner le mot de passe de ce compte.",
		Action:      "Prévenir la personne titulaire du compte, vérifier qu'elle n'a pas simplement oublié son mot de passe, et activer la double authentification.",
		Urgency:     "dans la journée",
	},
	"auth.many-accounts.source": {
		What:        "Une même adresse a essayé de se connecter à de nombreux comptes différents.",
		Consequence: "Quelqu'un essaie peut-être un mot de passe courant sur tous les comptes.",
		Action:      "Bloquer l'adresse si elle est inconnue et vérifier qu'aucun des comptes visés n'a réussi à se connecter.",
		Urgency:     "dans l'heure",
	},
	"auth.success-after-failures": {
		What:        "Un compte a réussi à se connecter juste après de nombreux essais ratés.",
		Consequence: "Le mot de passe a peut-être été deviné : quelqu'un peut agir avec les droits de ce compte.",
		Action:      "Contacter la personne titulaire ; si ce n'était pas elle, changer le mot de passe, fermer ses sessions et vérifier ses dernières actions.",
		Urgency:     "immédiatement",
	},
	"network.many-ports.source": {
		What:        "Une même adresse a contacté de nombreux services différents en peu de temps.",
		Consequence: "Quelqu'un fait peut-être l'inventaire de vos machines pour chercher un point d'entrée.",
		Action:      "Vérifier si c'est un outil d'inventaire connu ; sinon bloquer l'adresse et vérifier que seuls les services utiles sont ouverts.",
		Urgency:     "dans la journée",
	},
	"audit.trail-cleared": {
		What:        "Les journaux d'une machine surveillée ont été effacés ou leur enregistrement a été arrêté.",
		Consequence: "C'est souvent fait pour effacer des traces : quelqu'un a peut-être déjà pris la main sur cette machine.",
		Action:      "Demander qui a fait cette opération ; si personne ne la reconnaît, isoler la machine et faire appel à un spécialiste.",
		Urgency:     "immédiatement",
	},
	"agent.malware.detected": {
		What:        "L'agent GHOST a trouvé sur une machine un fichier reconnu comme malveillant (règle de contenu ou empreinte connue).",
		Consequence: "Si ce fichier est exécuté, la machine peut être prise en main ou ses données chiffrées.",
		Action:      "Approuver la mise en quarantaine du fichier proposée dans la console (réversible) et, si d'autres signes existent, l'isolement réseau de la machine ; chercher d'où vient le fichier.",
		Urgency:     "immédiatement",
	},
	"trust.chain-break": {
		What:        "La chaîne de confiance d'un déploiement s'est rompue : ce qui tourne ne correspond plus à l'artefact approuvé, ou son build, sa source, son SBOM, son identité, son certificat ou son propriétaire pose problème.",
		Consequence: "Un programme non vérifié tourne peut-être en production, ou un maillon n'est plus sous la responsabilité de personne.",
		Action:      "Ouvrir le graphe de confiance du déploiement, identifier le maillon rompu et redéployer depuis un artefact approuvé ou rétablir le maillon manquant.",
		Urgency:     "dans la journée",
	},
	"crypto.pq-regression": {
		What:        "Un service qui utilisait un échange de clés post-quantique (hybride ML-KEM) est revenu à la cryptographie classique, ou sa préparation quantique a baissé.",
		Consequence: "Les échanges enregistrés à partir de maintenant pourront être déchiffrés quand un calculateur quantique suffisant existera (« récolter maintenant, déchiffrer plus tard »).",
		Action:      "Vérifier la configuration TLS ou SSH du service (mise à jour, changement de répartiteur de charge, retour arrière) et réactiver l'échange hybride.",
		Urgency:     "dans la semaine",
	},
	"agent.fim.changed": {
		What:        "Un fichier surveillé (configuration, programme, tâche planifiée) a été modifié, ajouté ou supprimé.",
		Consequence: "Si personne ne l'a changé volontairement, c'est peut-être une persistance installée par un attaquant.",
		Action:      "Vérifier avec l'équipe informatique si la modification était prévue ; sinon comparer avec la sauvegarde et ouvrir un dossier d'incident.",
		Urgency:     "dans la journée",
	},
	"account.privileged-group-add": {
		What:        "Un compte a été ajouté à un groupe qui donne des droits d'administration.",
		Consequence: "Si cet ajout n'était pas prévu, quelqu'un s'est peut-être donné les pleins pouvoirs.",
		Action:      "Vérifier avec l'équipe informatique que l'ajout était voulu ; sinon retirer le compte du groupe et changer ses mots de passe.",
		Urgency:     "dans l'heure",
	},
	"file.mass-change.host": {
		What:        "Un très grand nombre de fichiers ont été modifiés en peu de temps sur une machine.",
		Consequence: "C'est le signe possible d'un logiciel qui chiffre les fichiers pour demander une rançon.",
		Action:      "Débrancher la machine du réseau sans l'éteindre, prévenir l'équipe informatique et vérifier vos sauvegardes.",
		Urgency:     "immédiatement",
	},
	"network.internal-scan.source": {
		What:        "Une machine du réseau interne a contacté un grand nombre d'autres machines internes en quelques minutes.",
		Consequence: "C'est le comportement d'un outil d'inventaire, mais aussi d'un programme malveillant qui cherche où se propager.",
		Action:      "Vérifier si un inventaire ou un audit autorisé était prévu depuis cette machine ; sinon l'isoler et l'examiner.",
		Urgency:     "dans l'heure",
	},
	"network.new-device.sensor": {
		What:        "Une adresse interne jamais vue depuis un mois apparaît dans les flux du réseau.",
		Consequence: "C'est souvent un nouvel appareil légitime, mais un équipement inconnu branché au réseau peut aussi servir à une intrusion.",
		Action:      "Identifier l'appareil (inventaire, adresse MAC, emplacement) et le rattacher à une personne ou le retirer.",
		Urgency:     "dans la journée",
	},
	"network.new-service.host": {
		What:        "Une machine interne répond sur un port réseau qu'elle n'utilisait pas.",
		Consequence: "Un nouveau service peut être une installation prévue, ou une porte ouverte par un programme non autorisé.",
		Action:      "Vérifier auprès de l'équipe informatique que ce service est voulu ; sinon l'arrêter et chercher qui l'a installé.",
		Urgency:     "dans la semaine",
	},
	"network.new-outbound-port.source": {
		What:        "Une machine interne envoie du trafic vers Internet sur un port qu'elle n'utilisait pas.",
		Consequence: "C'est parfois un nouveau logiciel, mais un programme malveillant utilise souvent un port inhabituel pour joindre son serveur.",
		Action:      "Identifier le programme à l'origine de ce trafic sur la machine et vérifier la destination.",
		Urgency:     "dans la semaine",
	},
	"network.outbound-volume.source": {
		What:        "Une machine interne a envoyé vers Internet beaucoup plus de données que d'habitude à cette heure-ci.",
		Consequence: "Cela peut être une sauvegarde ou une mise à jour, mais aussi une fuite de données en cours.",
		Action:      "Identifier la destination et le programme ; si l'envoi n'est pas expliqué, couper l'accès de la machine à Internet.",
		Urgency:     "immédiatement",
	},
	"auth.off-hours.account": {
		What:        "Un compte s'est connecté à une heure où il n'est jamais utilisé.",
		Consequence: "C'est parfois du travail en horaires décalés, mais cela peut aussi être une personne qui utilise un mot de passe volé.",
		Action:      "Demander à la personne titulaire si elle reconnaît cette connexion.",
		Urgency:     "dans la journée",
	},
	"auth.new-source.account": {
		What:        "Un compte s'est connecté depuis une adresse jamais vue pour lui.",
		Consequence: "C'est souvent normal (déplacement, nouveau réseau), mais cela peut aussi être une personne qui utilise un mot de passe volé.",
		Action:      "Demander à la personne titulaire si elle reconnaît cette connexion.",
		Urgency:     "dans la semaine",
	},
	"auth.new-host.account": {
		What:        "Un compte s'est connecté sur une machine qu'il n'utilise pas d'habitude.",
		Consequence: "C'est souvent normal, mais cela peut aussi être quelqu'un qui se déplace d'une machine à l'autre avec un compte volé.",
		Action:      "Demander à la personne titulaire si elle reconnaît cette connexion.",
		Urgency:     "dans la semaine",
	},
	"auth.failures-spike.host": {
		What:        "Une machine reçoit beaucoup plus de connexions ratées que d'habitude.",
		Consequence: "Quelqu'un essaie peut-être de deviner des mots de passe sur cette machine.",
		Action:      "Regarder d'où viennent ces essais et bloquer les adresses inconnues.",
		Urgency:     "dans la journée",
	},
	"web.attack-requests.source": {
		What:        "Une même adresse a envoyé à votre site plusieurs requêtes qui cherchent une faille (lecture de fichiers du serveur, injection dans la base de données, insertion de script).",
		Consequence: "Si le site a une faille de ce type, quelqu'un pourrait lire des données (clients, commandes) ou modifier les pages.",
		Action:      "Bloquer l'adresse (pare-feu, WAF ou hébergeur), vérifier que le site, ses extensions et son thème sont à jour, et regarder si ces requêtes ont reçu une réponse normale (code 200).",
		Urgency:     "dans l'heure",
	},
	"web.scanner.source": {
		What:        "Votre site est exploré par un outil automatique qui cherche des faiblesses connues ou des fichiers sensibles oubliés (sauvegardes, configuration).",
		Consequence: "C'est très fréquent sur Internet, mais si un fichier sensible est accessible, des mots de passe ou des données peuvent fuiter.",
		Action:      "Vérifier qu'aucun fichier de sauvegarde ou de configuration (.env, .git, .sql) n'est accessible depuis Internet ; bloquer l'adresse si le volume gêne.",
		Urgency:     "dans la journée",
	},
	"web.admin-login.source": {
		What:        "Une même adresse tente de nombreuses connexions à l'espace d'administration de votre site.",
		Consequence: "Quelqu'un essaie peut-être de deviner le mot de passe administrateur pour prendre le contrôle du site ou de la boutique.",
		Action:      "Bloquer l'adresse, activer la double authentification sur les comptes administrateurs et limiter l'accès à l'administration (adresses autorisées, extension de protection).",
		Urgency:     "dans l'heure",
	},
	"web.server-errors-spike.host": {
		What:        "Votre site renvoie beaucoup plus d'erreurs serveur que d'habitude.",
		Consequence: "Des visiteurs ou des clients ne peuvent peut-être plus commander ; cela peut venir d'une panne, d'une mise à jour ratée ou d'une surcharge volontaire.",
		Action:      "Ouvrir le site pour vérifier qu'il fonctionne et prévenir l'hébergeur ou le prestataire du site.",
		Urgency:     "immédiatement",
	},
	"web.site-down.host": {
		What:        "Votre site ne répond plus, ou répond par des erreurs, depuis plusieurs vérifications de suite.",
		Consequence: "Vos visiteurs et vos clients ne peuvent plus l'utiliser. C'est le plus souvent une panne (hébergeur, mise à jour, certificat), parfois une surcharge volontaire.",
		Action:      "Ouvrir le site pour confirmer, puis prévenir l'hébergeur ou le prestataire du site.",
		Urgency:     "immédiatement",
	},
	"web.page-new-script-domain.host": {
		What:        "Une page surveillée de votre site (par exemple la page de paiement) charge un script venant d'un site jamais vu jusqu'ici.",
		Consequence: "C'est la méthode des pirates qui volent les numéros de cartes bancaires en ajoutant un script caché à la page de paiement. Ce peut aussi être un ajout normal (nouvel outil de statistiques, nouveau prestataire).",
		Action:      "Demander à la personne qui gère le site si ce script a été ajouté volontairement ; sinon le retirer immédiatement, changer les mots de passe d'administration et prévenir votre prestataire de paiement.",
		Urgency:     "immédiatement",
	},
	"web.cms-admin-created.host": {
		What:        "Un nouveau compte administrateur a été créé (ou un compte a reçu les droits d'administrateur) dans l'administration de votre site.",
		Consequence: "Si ce n'est pas vous, quelqu'un a pris le contrôle de votre site ou de votre boutique et se garde un accès.",
		Action:      "Vérifier qui a créé ce compte ; si personne ne le reconnaît, le supprimer, changer tous les mots de passe d'administration et faire vérifier le site.",
		Urgency:     "immédiatement",
	},
	"web.cms-extension-installed.host": {
		What:        "Une extension, un module ou un thème a été installé ou activé sur votre site.",
		Consequence: "C'est souvent normal. Mais une extension inconnue peut servir de porte dérobée.",
		Action:      "Vérifier que c'est voulu et que l'extension vient d'une source officielle.",
		Urgency:     "dans la journée",
	},
	"web.certificate.host": {
		What:        "Le certificat de sécurité de votre site (le cadenas du navigateur) a expiré, n'est pas valide ou expire dans moins de 30 jours.",
		Consequence: "Les visiteurs voient ou verront une alerte de sécurité et beaucoup quitteront le site ; les échanges ne sont plus protégés de façon fiable.",
		Action:      "Renouveler le certificat (souvent automatique chez l'hébergeur : vérifier que le renouvellement fonctionne).",
		Urgency:     "dans la semaine si l'expiration est proche, immédiatement s'il a expiré",
	},
	"ghost.detect.saturation": {
		What:        "GHOST a reçu plus d'évènements qu'il ne peut en analyser.",
		Consequence: "Des alertes ont pu être manquées pendant ce pic.",
		Action:      "Prévenir l'administrateur de GHOST : il faut augmenter les ressources ou réduire le volume envoyé.",
		Urgency:     "dans la journée",
	},
	"ghost.source.silent": {
		What:        "Une source surveillée n'envoie plus rien depuis un moment.",
		Consequence: "Ce qui se passe sur cette machine ou cet équipement n'est plus surveillé.",
		Action:      "Vérifier que l'équipement est allumé, connecté et que son envoi de journaux fonctionne.",
		Urgency:     "dans l'heure",
	},
}

// Explain returns the plain explanation of a rule. An unknown rule (a
// custom or Sigma rule) gets a generic but honest explanation.
func Explain(rule string) Plain {
	if p, ok := explanations[rule]; ok {
		return p
	}
	if strings.HasPrefix(rule, "sigma.") || strings.Contains(rule, "sigma") {
		return Plain{
			What:        "Une règle de détection ajoutée par votre équipe s'est déclenchée.",
			Consequence: "Elle signale un comportement que votre équipe a jugé suspect.",
			Action:      "Transmettre l'alerte à la personne qui gère la sécurité.",
			Urgency:     "selon la gravité",
		}
	}
	return Plain{
		What:        "GHOST a repéré un comportement inhabituel.",
		Consequence: "Il peut s'agir d'une activité normale ou d'une tentative d'intrusion.",
		Action:      "Transmettre l'alerte à la personne qui gère la sécurité pour vérification.",
		Urgency:     "selon la gravité",
	}
}

// severityFR names a severity for people.
func severityFR(s string) string {
	switch strings.ToLower(s) {
	case "critical":
		return "CRITIQUE"
	case "high":
		return "ÉLEVÉ"
	case "medium":
		return "MOYEN"
	case "low":
		return "FAIBLE"
	default:
		return strings.ToUpper(s)
	}
}
