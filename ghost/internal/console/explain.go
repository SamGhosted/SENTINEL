// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package console

import (
	"regexp"
	"strings"
)

// Refusals and errors say what happened, what to do next and whom to ask
// (interface review, point 4). The daemon (ghostd) answers in English: its
// most frequent refusals are rendered in French here; any other English
// message is introduced as such and kept verbatim, for the administrator.

type errHelp struct {
	re      *regexp.Regexp
	fr      string // French cause; empty keeps the message
	next    string
	contact string
}

const (
	whoAdmin     = "l'administrateur de GHOST"
	whoServer    = "l'administrateur du serveur GHOST"
	whoMandate   = "le responsable du mandat chez le client"
	whoApprover  = "un approbateur du mandat"
	whoConsoleAd = "un administrateur de la console (Administration › Utilisateurs)"
)

var errHelps = []errHelp{
	{regexp.MustCompile(`(?i)is outside every proven IP range|outside .*scope|hors (du )?(périmètre|mandat)`), "La cible n'appartient pas au périmètre prouvé du mandat.",
		"Choisissez une cible du mandat, ou faites ajouter cette adresse au périmètre avec sa preuve de propriété (sudo ghost-perimetre).", whoMandate},
	{regexp.MustCompile(`(?i)overlaps an excluded range`), "La cible est dans une plage exclue par le client.",
		"Retirez cette adresse de la demande : le client l'a explicitement exclue.", whoMandate},
	{regexp.MustCompile(`(?i)unknown mandate|mandat inconnu`), "Le mandat indiqué n'est pas connu du démon.",
		"Vérifiez son nom dans Évaluer › Mandats, ou publiez-le avec « sudo ghost-perimetre ».", whoAdmin},
	{regexp.MustCompile(`(?i)kill switch is recorded for this mandate|stopped mandate is never lifted`), "Ce mandat a été arrêté en urgence : il reste arrêté pour de bon.",
		"Créez un mandat de remplacement au même périmètre, sur le serveur : sudo ghost-perimetre --remplacer NOM-DU-MANDAT (il sera nommé NOM-2).", whoMandate},
	{regexp.MustCompile(`(?i)mandate inactive|kill switch|arrêt d'urgence`), "Le mandat est inactif ou un arrêt d'urgence est en vigueur.",
		"Aucune évaluation ne peut partir tant que l'arrêt n'est pas levé (administrateur d'instance : palette Ctrl+K « Lever l'arrêt d'urgence », ou ghostd kill -lift) ou que le mandat n'est pas renouvelé.", whoMandate},
	{regexp.MustCompile(`(?i)exceeds the mandate level`), "Le niveau demandé dépasse celui autorisé par le mandat.",
		"Choisissez un niveau inférieur, ou faites signer un mandat de niveau supérieur.", whoMandate},
	{regexp.MustCompile(`(?i)requester cannot approve their own`), "Le demandeur ne peut pas approuver sa propre demande.",
		"Demandez l'approbation à une autre personne inscrite comme approbateur.", whoApprover},
	{regexp.MustCompile(`(?i)not a registered approver|no such approver key|no live approval`), "Votre compte n'est pas inscrit comme approbateur de ce mandat.",
		"Faites approuver par une personne inscrite, ou faites-vous ajouter comme approbateur (--providers/--clients de ghost-perimetre).", whoAdmin},
	{regexp.MustCompile(`(?i)already approved`), "Vous avez déjà approuvé cette demande.",
		"Il manque l'approbation d'une autre personne.", whoApprover},
	{regexp.MustCompile(`(?i)signature (verification failed|does not verify)`), "La signature de l'approbation est invalide.",
		"Refaites l'approbation avec votre propre clé ; si cela persiste, la clé enregistrée n'est pas la bonne.", whoAdmin},
	{regexp.MustCompile(`(?i)SOC contact required`), "Dès le niveau 3, le mandat doit indiquer un contact du centre de supervision du client.",
		"Relancez « sudo ghost-perimetre » avec l'option --soc.", whoMandate},
	{regexp.MustCompile(`(?i)campaign`), "",
		"Indiquez la campagne annoncée au client (dès le niveau 3) et vérifiez ses dates et techniques.", whoMandate},
	{regexp.MustCompile(`(?i)module blue not enabled|blue module: monitoring is not running|blue .* is not available`), "Le module de défense (Blue) n'est pas actif sur ce serveur.",
		"Réinstallez GHOST avec le module blue (installation par défaut) ou ajoutez « blue » aux modules de la configuration, puis redémarrez le service.", whoServer},
	{regexp.MustCompile(`(?i)démon GHOST non relié|connect: no such file|connection refused|dial unix`), "Le démon GHOST ne répond pas.",
		"Vérifiez que le service tourne : sudo systemctl status ghost@main.", whoServer},
	{regexp.MustCompile(`(?i)journal indisponible|not journaled|audit ledger`), "Le journal d'audit est indisponible : par sécurité, rien n'a été fait.",
		"Vérifiez l'espace disque et l'état du service ; l'action pourra être relancée ensuite.", whoServer},
	{regexp.MustCompile(`(?i)rôle insuffisant|reserved to the instance administrators|only an instance administrator`), "",
		"Cette opération demande un rôle plus élevé.", whoConsoleAd},
	{regexp.MustCompile(`(?i)Internet|no such host|i/o timeout|TLS handshake`), "",
		"Vérifiez l'accès à Internet du serveur (proxy, pare-feu).", whoServer},
	{regexp.MustCompile(`(?i)CAP_NET_RAW`), "", "Utilisez « Évaluer le réseau », qui trouve les mêmes machines.", whoAdmin},
	{regexp.MustCompile(`(?i)session expirée|connexion requise`), "", "Reconnectez-vous.", ""},
	{regexp.MustCompile(`(?i)jeton anti-falsification`), "La page n'est plus à jour.", "Rechargez la page puis recommencez.", ""},
}

var reEnglish = regexp.MustCompile(`(?i)\b(the|is|not|must|needs|invalid|unknown|required|cannot|no such|failed|refusing|exceeds|already|approval|request|denied|error|missing|allowed|does|only|with|for|of|to)\b`)

// explainError returns the cause in French, the next step and whom to ask.
func explainError(msg string) (cause, next, contact string) {
	cause = msg
	for _, h := range errHelps {
		if h.re.MatchString(msg) {
			if h.fr != "" {
				cause = h.fr
			}
			return cause, h.next, h.contact
		}
	}
	if looksEnglish(msg) {
		return "Le démon GHOST a refusé l'opération.", "Transmettez le détail technique ci-dessous à l'administrateur : il indique la règle en cause.", whoAdmin
	}
	return cause, "", ""
}

func looksEnglish(msg string) bool {
	return reEnglish.MatchString(msg) && !strings.ContainsAny(msg, "éèàùçêâô«")
}

// explainReason renders one reason of the decision point in French, with its
// next step and contact, keeping the daemon's own words when they differ.
func explainReason(why string) string {
	cause, next, contact := explainError(why)
	out := cause
	if next != "" {
		out += " À faire : " + next
	}
	if contact != "" {
		out += " Contact : " + contact + "."
	}
	if cause != why {
		out += " (détail : " + why + ")"
	}
	return out
}
