// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package ctl

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/pqsig"
)

// MandateForm is the single form a client fills in once to authorise levels
// 3 to 5 (ghost-perimetre --modele / --depuis). It is read on the GHOST
// server only: the console offers the blank form, never takes it back, so a
// web session can never extend a scope.
type MandateForm struct {
	Mandate, Org, SOC                  string
	Level                              model.Level
	Targets, Preprod                   []string
	Operators, Providers, Clients      []string
	Days, Rate                         int
	Keys                               []WorldApprovalKey
	ClientName, ClientRole, ClientDate string
	Authorised                         bool
}

// LevelTechniques are the techniques a campaign announces for each level a
// mandate allows (§12.1: the decision point checks the announced technique).
// The names are those of the engines (ctl imports no engine); a test in
// cmd/ghostd checks they still match.
var LevelTechniques = map[model.Level][]string{
	model.L3: {"exposed-resource-check", "web-exposure-check"},
	model.L4: {"resource-characterization"},
	model.L5: {"reversible-config-change"},
}

// TechniquesUpTo lists the techniques announced for a mandate up to max.
func TechniquesUpTo(max model.Level) []string {
	var out []string
	for _, l := range []model.Level{model.L3, model.L4, model.L5} {
		if l <= max {
			out = append(out, LevelTechniques[l]...)
		}
	}
	return out
}

// MandateFormTemplate is the blank form. Lines starting with # are notes.
const MandateFormTemplate = `# MANDAT D'ÉVALUATION DE SÉCURITÉ AUTORISÉE — GHOST
#
# Un seul mandat couvre les niveaux 3, 4 et 5 : remplissez-le une fois,
# signez-le (dernière partie) et renvoyez-le à votre auditeur. Il le charge
# sur le serveur GHOST : sudo ghost-perimetre --depuis CE-FICHIER
#
# Écrivez après les deux-points. Listes : séparées par des virgules.
# Les lignes commençant par # sont des explications, gardez-les.
#
# Niveaux :
#   3 = contrôles actifs des faiblesses (sites web, fichiers exposés) ;
#   4 = investigation approfondie (analyse des ressources trouvées) ;
#   5 = correction approuvée (changement réversible, en préproduction seulement).
# Même avec ce mandat, chaque action de niveau 4 ou 5 doit encore être
# approuvée au moment voulu par un approbateur de l'auditeur ET un du client,
# chacun avec sa clé personnelle. Le mandat autorise ; il ne lance rien.

## 1. Le mandat
# Nom court, minuscules (ex. m-acme-2027)
mandat:
# Identifiant de votre organisation, minuscules (ex. acme)
organisation:
# Niveau maximum autorisé : 3, 4 ou 5
niveau: 3
# Durée de validité en jours (1 à 365)
duree_jours: 30
# Requêtes par seconde au plus (1 à 200)
debit: 20

## 2. Le périmètre
# Machines autorisées : adresses privées ou noms (ex. 10.0.0.30, intranet.acme.local)
machines:
# Niveau 5 seulement : machines de PRÉPRODUCTION (sans données réelles),
# les seules où une correction peut être appliquée. Doivent être dans « machines ».
preproduction:
# Contact prévenu de la campagne (équipe sécurité ou responsable des machines)
contact:

## 3. Les personnes (noms des comptes de la console GHOST)
# Qui lance les contrôles (côté auditeur)
operateurs:
# Qui approuve pour l'auditeur
approbateurs_auditeur:
# Qui approuve pour le client (obligatoire dès le niveau 4)
approbateurs_client:

## 4. Clés des approbateurs (niveaux 4 et 5)
# Une ligne par approbateur : cle: NOM ID-DE-CLÉ CLÉ-PUBLIQUE-ED25519-EN-BASE64
# Chaque approbateur crée sa clé lui-même ; seule la partie publique va ici.
# cle: ana ana-k1 MCowBQYDK2VwAyEA...

## 5. Autorisation du client
# Nom et fonction de la personne qui a le pouvoir d'autoriser l'évaluation
signataire_nom:
signataire_fonction:
# Date (AAAA-MM-JJ)
signataire_date:
# Écrivez « oui » : j'autorise l'évaluation de sécurité des machines ci-dessus,
# dans les limites de ce mandat, et je confirme qu'elles appartiennent à mon
# organisation ou que j'ai le droit d'en autoriser l'évaluation.
j_autorise:
`

func splitForm(v string) []string {
	var out []string
	for _, p := range strings.Split(v, ",") {
		if p = strings.TrimSpace(p); p != "" && !containsStr(out, p) {
			out = append(out, p)
		}
	}
	return out
}

func containsStr(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// ParseMandateForm reads a filled form. It checks the form itself (fields,
// levels, keys, authorisation); the scope checks are perimeter's.
func ParseMandateForm(b []byte) (MandateForm, error) {
	f := MandateForm{Level: model.L3, Days: 30, Rate: 20}
	if len(b) > 64<<10 {
		return f, errors.New("formulaire trop long")
	}
	seen := map[string]bool{}
	sc := bufio.NewScanner(bytes.NewReader(b))
	n := 0
	for sc.Scan() {
		n++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			return f, fmt.Errorf("ligne %d : « clé: valeur » attendu", n)
		}
		k, v = strings.TrimSpace(strings.ToLower(k)), strings.TrimSpace(v)
		if k != "cle" && k != FormSignatureField && seen[k] {
			return f, fmt.Errorf("ligne %d : « %s » donné deux fois", n, k)
		}
		seen[k] = true
		var err error
		switch k {
		case "mandat":
			f.Mandate = v
		case "organisation":
			f.Org = v
		case "niveau":
			l, e := strconv.Atoi(v)
			if e != nil || l < 3 || l > 5 {
				return f, fmt.Errorf("ligne %d : niveau 3, 4 ou 5", n)
			}
			f.Level = model.Level(l)
		case "duree_jours":
			f.Days, err = strconv.Atoi(v)
		case "debit":
			f.Rate, err = strconv.Atoi(v)
		case "machines":
			f.Targets = splitForm(v)
		case "preproduction":
			f.Preprod = splitForm(v)
		case "contact":
			f.SOC = v
		case "operateurs":
			f.Operators = splitForm(v)
		case "approbateurs_auditeur":
			f.Providers = splitForm(v)
		case "approbateurs_client":
			f.Clients = splitForm(v)
		case "cle":
			p := strings.Fields(v)
			if len(p) != 3 {
				return f, fmt.Errorf("ligne %d : « cle: NOM ID CLÉ-PUBLIQUE » attendu", n)
			}
			if pk, e := base64.StdEncoding.DecodeString(p[2]); e != nil || !pqsig.ValidPublicKey(pk) {
				return f, fmt.Errorf("ligne %d : la clé publique de %s n'est pas une clé d'approbation GHOST (créez-la avec ghost-cle creer)", n, p[0])
			}
			f.Keys = append(f.Keys, WorldApprovalKey{Subject: p[0], KeyID: p[1], PublicKey: p[2]})
		case "signataire_nom":
			f.ClientName = v
		case "signataire_fonction":
			f.ClientRole = v
		case "signataire_date":
			f.ClientDate = v
		case FormSignatureField:
			// checked by VerifyMandateForm
		case "j_autorise":
			f.Authorised = strings.EqualFold(v, "oui")
		default:
			return f, fmt.Errorf("ligne %d : champ inconnu « %s »", n, k)
		}
		if err != nil {
			return f, fmt.Errorf("ligne %d : nombre attendu pour %s", n, k)
		}
	}
	if err := sc.Err(); err != nil {
		return f, err
	}
	switch {
	case !f.Authorised:
		return f, errors.New("le client n'a pas écrit « oui » à « j_autorise » : sans autorisation écrite, rien n'est déclaré")
	case f.ClientName == "" || f.ClientRole == "" || f.ClientDate == "":
		return f, errors.New("signataire_nom, signataire_fonction et signataire_date sont requis")
	}
	return f, f.CheckLevel()
}

// CheckLevel checks what levels 4 and 5 need on top of level 3.
func (f MandateForm) CheckLevel() error {
	if f.Level >= model.L4 && len(f.Clients) == 0 {
		return errors.New("niveau 4 ou 5 : au moins un approbateur du client est requis (approbateurs_client)")
	}
	if f.Level >= model.L5 && len(f.Preprod) == 0 {
		return errors.New("niveau 5 : indiquez les machines de préproduction, seules autorisées à recevoir une correction")
	}
	for _, p := range f.Preprod {
		if !containsStr(f.Targets, p) {
			return fmt.Errorf("préproduction : %s n'est pas dans les machines autorisées", p)
		}
	}
	if f.Level < model.L5 && len(f.Preprod) > 0 {
		return errors.New("préproduction : utile au niveau 5 seulement")
	}
	return nil
}

// ParseMandateFormKeys reads only "cle:" lines (an administrator's key).
func ParseMandateFormKeys(b []byte) ([]WorldApprovalKey, error) {
	var out []WorldApprovalKey
	for _, l := range strings.Split(string(b), "\n") {
		l = strings.TrimSpace(l)
		if l == "" {
			continue
		}
		k, v, _ := strings.Cut(l, ":")
		p := strings.Fields(v)
		if strings.TrimSpace(k) != "cle" || len(p) != 3 {
			return nil, errors.New("« cle: NOM ID CLÉ-PUBLIQUE » attendu")
		}
		if pk, e := base64.StdEncoding.DecodeString(p[2]); e != nil || !pqsig.ValidPublicKey(pk) {
			return nil, fmt.Errorf("la clé publique de %s n'est pas une clé d'approbation GHOST (créez-la avec ghost-cle creer)", p[0])
		}
		out = append(out, WorldApprovalKey{Subject: p[0], KeyID: p[1], PublicKey: p[2]})
	}
	if len(out) == 0 {
		return nil, errors.New("aucune clé")
	}
	return out, nil
}
