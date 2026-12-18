// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package cases

import "time"

// Incident response guides (E16): checkable, time-stamped steps, linked to
// the NIS2 deadlines (the incident's awareness is the case's opening) and
// to the containment measures of the blue framework (level L5, approval,
// automatic rollback: GHOST proposes, never applies by itself).

// Step is one step of a guide.
type Step struct {
	ID    string `json:"id"`
	Phase string `json:"phase"` // qualifier, contenir, éradiquer, restaurer, déclarer, tirer les leçons
	Text  string `json:"text"`
	// NIS2 names the declaration the step prepares (early-warning,
	// notification, final, gdpr), if any.
	NIS2 string `json:"nis2,omitempty"`
	// Containment names the blue response the step proposes
	// (host_isolate, account_disable, address_block, session_revoke).
	Containment string `json:"containment,omitempty"`
}

// Playbook is a guide.
type Playbook struct {
	ID    string `json:"id"`
	Title string `json:"title"`
	// PersonalData: the incident kind usually touches personal data (the
	// GDPR notification to the CNIL is then expected).
	PersonalData bool   `json:"personal_data"`
	Steps        []Step `json:"steps"`
}

func (p Playbook) hasStep(id string) bool {
	for _, s := range p.Steps {
		if s.ID == id {
			return true
		}
	}
	return false
}

// StepState is the state of one step in a case.
type StepState struct {
	State   string    `json:"state"` // done, skipped, todo
	By      string    `json:"by"`
	At      time.Time `json:"at"`
	Comment string    `json:"comment,omitempty"`
}

// PlaybookState is the guide followed in a case.
type PlaybookState struct {
	ID      string               `json:"id"`
	Started time.Time            `json:"started"`
	Steps   map[string]StepState `json:"steps"`
}

var common = []Step{
	{ID: "declare-24h", Phase: "déclarer", NIS2: "early-warning", Text: "Si l'incident est susceptible d'être important : alerte précoce à l'autorité (ANSSI / CERT-FR) dans les 24 heures (registre NIS2 de la console)."},
	{ID: "declare-72h", Phase: "déclarer", NIS2: "notification", Text: "Notification d'incident à l'autorité dans les 72 heures, avec la première évaluation (gravité, impact, indicateurs)."},
	{ID: "final-report", Phase: "déclarer", NIS2: "final", Text: "Rapport final à l'autorité dans le mois qui suit la notification."},
	{ID: "lessons", Phase: "tirer les leçons", Text: "Réunion de retour d'expérience : causes, ce qui a marché, actions de correction (suivi des corrections)."},
}

var gdpr = Step{ID: "cnil-72h", Phase: "déclarer", NIS2: "gdpr", Text: "Données personnelles touchées : notification de violation à la CNIL dans les 72 heures, et information des personnes si le risque est élevé."}

func with(steps []Step, personal bool) []Step {
	out := append([]Step(nil), steps...)
	out = append(out, common[0], common[1])
	if personal {
		out = append(out, gdpr)
	}
	return append(out, common[2], common[3])
}

var playbooks = []Playbook{
	{ID: "ransomware", Title: "Rançongiciel", PersonalData: true, Steps: with([]Step{
		{ID: "isolate", Phase: "contenir", Containment: "host_isolate", Text: "Isoler du réseau les machines touchées, sans les éteindre (préserver la mémoire et les preuves)."},
		{ID: "block", Phase: "contenir", Containment: "address_block", Text: "Bloquer les adresses de commande et de contrôle identifiées."},
		{ID: "evidence", Phase: "qualifier", Text: "Collecter les preuves en lecture (processus, connexions, sessions, tâches planifiées, journaux) avec leurs empreintes."},
		{ID: "scope", Phase: "qualifier", Text: "Délimiter l'étendue : machines chiffrées, comptes utilisés, date de la première compromission."},
		{ID: "no-pay", Phase: "qualifier", Text: "Ne pas payer la rançon sans l'avis des autorités et de l'assureur ; déposer plainte."},
		{ID: "backups", Phase: "restaurer", Text: "Vérifier qu'une sauvegarde saine et antérieure à la compromission existe et n'est pas atteinte."},
		{ID: "rebuild", Phase: "éradiquer", Text: "Reconstruire depuis des supports sains, changer tous les mots de passe d'administration."},
		{ID: "restore", Phase: "restaurer", Text: "Restaurer les données, vérifier par une nouvelle évaluation GHOST avant la remise en service."},
	}, true)},
	{ID: "account", Title: "Compte compromis", PersonalData: true, Steps: with([]Step{
		{ID: "revoke", Phase: "contenir", Containment: "session_revoke", Text: "Révoquer les sessions ouvertes du compte."},
		{ID: "disable", Phase: "contenir", Containment: "account_disable", Text: "Désactiver le compte le temps de l'analyse."},
		{ID: "evidence", Phase: "qualifier", Text: "Collecter les journaux de connexion et les règles de messagerie (transferts, suppressions) en lecture."},
		{ID: "actions", Phase: "qualifier", Text: "Établir ce que le compte a fait : accès, envois, partages, changements de droits."},
		{ID: "reset", Phase: "éradiquer", Text: "Réinitialiser le mot de passe et la double authentification ; retirer les règles et accès ajoutés."},
		{ID: "mfa", Phase: "restaurer", Text: "Réactiver le compte avec la double authentification imposée."},
	}, true)},
	{ID: "leak", Title: "Fuite de données", PersonalData: true, Steps: with([]Step{
		{ID: "stop", Phase: "contenir", Containment: "address_block", Text: "Arrêter la fuite : fermer l'accès exposé, bloquer la destination."},
		{ID: "evidence", Phase: "qualifier", Text: "Collecter les journaux d'accès et de transfert en lecture, avec leurs empreintes."},
		{ID: "which", Phase: "qualifier", Text: "Identifier les données sorties, leur volume et les personnes concernées."},
		{ID: "fix", Phase: "éradiquer", Text: "Corriger la cause (droits, partage public, compte compromis, faiblesse)."},
	}, true)},
	{ID: "defacement", Title: "Site défiguré", Steps: with([]Step{
		{ID: "offline", Phase: "contenir", Text: "Mettre le site en maintenance ou le retirer ; prévenir l'hébergeur."},
		{ID: "block", Phase: "contenir", Containment: "address_block", Text: "Bloquer les adresses à l'origine des modifications (Apicu, pare-feu)."},
		{ID: "evidence", Phase: "qualifier", Text: "Conserver une copie du site modifié et ses journaux (empreintes au registre)."},
		{ID: "entry", Phase: "qualifier", Text: "Trouver le point d'entrée : extension, compte d'administration, faiblesse connue."},
		{ID: "clean", Phase: "éradiquer", Text: "Restaurer une version saine, mettre à jour le CMS et ses extensions, changer les mots de passe."},
	}, false)},
	{ID: "phishing", Title: "Hameçonnage réussi", PersonalData: true, Steps: with([]Step{
		{ID: "revoke", Phase: "contenir", Containment: "session_revoke", Text: "Révoquer les sessions des comptes qui ont saisi leurs identifiants."},
		{ID: "block", Phase: "contenir", Containment: "address_block", Text: "Bloquer le domaine et les adresses du faux site."},
		{ID: "purge", Phase: "contenir", Text: "Retirer le message des autres boîtes ; prévenir les collaborateurs."},
		{ID: "evidence", Phase: "qualifier", Text: "Conserver le message (en-têtes complets) et les journaux de connexion."},
		{ID: "reset", Phase: "éradiquer", Text: "Changer les mots de passe concernés et vérifier la double authentification."},
	}, true)},
}

// Playbooks returns the guides.
func Playbooks() []Playbook { return append([]Playbook(nil), playbooks...) }

// PlaybookByID returns one guide.
func PlaybookByID(id string) (Playbook, bool) {
	for _, p := range playbooks {
		if p.ID == id {
			return p, true
		}
	}
	return Playbook{}, false
}
