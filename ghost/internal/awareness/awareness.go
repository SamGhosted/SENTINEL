// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package awareness provides short security-awareness modules with quizzes,
// tracks completion per department, and prepares phishing-awareness
// exercises (B42).
//
// An exercise is an L3 action: it needs an active signed mandate whose
// scope lists every recipient mailbox ("mailbox:<address>") and that keeps
// L3 allowed. Plan only builds the ActionRequest; like every GHOST action
// it then goes through the decision point and is journaled before any
// message is sent. The landing page records that a link was followed and
// never reads what is typed: no credential is ever collected.
package awareness

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
)

// Question of a quiz; Answer is the index of the right choice.
type Question struct {
	Text    string
	Choices []string
	Answer  int
	Why     string
}

// Module is a short lesson followed by its quiz.
type Module struct {
	ID      string
	Title   string
	Minutes int
	Lesson  string
	Quiz    []Question
	PassPct int
}

// Modules shipped with GHOST.
var Modules = []Module{
	{ID: "hameconnage", Title: "Reconnaître un message d'hameçonnage", Minutes: 5, PassPct: 80,
		Lesson: "Vérifiez l'adresse réelle de l'expéditeur, survolez les liens avant de cliquer, méfiez-vous de l'urgence et des demandes de mot de passe. En cas de doute, signalez le message avec le bouton prévu.",
		Quiz: []Question{
			{Text: "Un message urgent vous demande votre mot de passe pour « éviter la fermeture du compte ». Que faites-vous ?", Choices: []string{"Je réponds vite", "Je le signale sans cliquer", "Je le transfère à un collègue"}, Answer: 1, Why: "Aucun service légitime ne demande un mot de passe par courriel."},
			{Text: "Le nom affiché est celui de votre directeur mais l'adresse est externe. C'est :", Choices: []string{"Normal", "Un signal d'alerte"}, Answer: 1, Why: "Le nom affiché se falsifie facilement ; l'adresse compte."},
			{Text: "Où vérifier la destination d'un lien ?", Choices: []string{"Dans le texte du lien", "En survolant le lien", "Dans l'objet du message"}, Answer: 1, Why: "Le texte peut mentir, la destination réelle s'affiche au survol."},
		}},
	{ID: "mots-de-passe", Title: "Mots de passe et double authentification", Minutes: 4, PassPct: 80,
		Lesson: "Un mot de passe long et unique par service, gardé dans un gestionnaire ; la double authentification partout où elle existe ; ne jamais communiquer un code reçu.",
		Quiz: []Question{
			{Text: "Réutiliser le même mot de passe sur deux sites :", Choices: []string{"Est sans risque", "Expose les deux si l'un fuit"}, Answer: 1, Why: "Une fuite sur un site sert à essayer les autres."},
			{Text: "Quelqu'un au téléphone vous demande le code reçu par SMS :", Choices: []string{"Je le donne", "Je refuse et je préviens"}, Answer: 1, Why: "Ce code ouvre votre compte ; personne n'a à le connaître."},
		}},
	{ID: "signalement", Title: "Signaler un incident", Minutes: 3, PassPct: 100,
		Lesson: "Signaler tôt limite les dégâts. Un signalement erroné ne coûte rien ; un incident tu coûte cher.",
		Quiz: []Question{
			{Text: "Vous avez cliqué sur un lien douteux. Vous :", Choices: []string{"Attendez de voir", "Prévenez tout de suite le support"}, Answer: 1, Why: "Les premières minutes comptent."},
		}},
}

// ModuleByID finds a module.
func ModuleByID(id string) (Module, bool) {
	for _, m := range Modules {
		if m.ID == id {
			return m, true
		}
	}
	return Module{}, false
}

// Result of one quiz attempt.
type Result struct {
	Person, Department, Module string
	Score                      int // percent
	Passed                     bool
	At                         time.Time
	Feedback                   []string // explanation of each wrong answer
}

// Grade scores answers (one index per question).
func Grade(m Module, person, dept string, answers []int, at time.Time) (Result, error) {
	if len(answers) != len(m.Quiz) {
		return Result{}, fmt.Errorf("awareness: %d answers for %d questions", len(answers), len(m.Quiz))
	}
	ok := 0
	r := Result{Person: person, Department: dept, Module: m.ID, At: at}
	for i, q := range m.Quiz {
		if answers[i] == q.Answer {
			ok++
		} else {
			r.Feedback = append(r.Feedback, q.Why)
		}
	}
	r.Score = ok * 100 / len(m.Quiz)
	r.Passed = r.Score >= m.PassPct
	return r, nil
}

// DeptStat is the completion of one department.
type DeptStat struct {
	Department        string
	People, Complete  int // people seen; people who passed every module
	AvgScore          int
	Clicked, Reported int // exercise outcomes
}

// Tracker aggregates results and exercise outcomes per department.
type Tracker struct {
	results  []Result
	outcomes []Outcome
}

// Add records a quiz result.
func (t *Tracker) Add(r Result) { t.results = append(t.results, r) }

// AddOutcome records an exercise outcome.
func (t *Tracker) AddOutcome(o Outcome) { t.outcomes = append(t.outcomes, o) }

// ByDepartment reports per department, sorted by name.
func (t *Tracker) ByDepartment() []DeptStat {
	type acc struct {
		passed map[string]map[string]bool
		sum, n int
		st     DeptStat
	}
	m := map[string]*acc{}
	get := func(d string) *acc {
		if m[d] == nil {
			m[d] = &acc{passed: map[string]map[string]bool{}, st: DeptStat{Department: d}}
		}
		return m[d]
	}
	for _, r := range t.results {
		a := get(r.Department)
		if a.passed[r.Person] == nil {
			a.passed[r.Person] = map[string]bool{}
		}
		if r.Passed {
			a.passed[r.Person][r.Module] = true
		}
		a.sum += r.Score
		a.n++
	}
	for _, o := range t.outcomes {
		a := get(o.Department)
		if o.Clicked {
			a.st.Clicked++
		}
		if o.Reported {
			a.st.Reported++
		}
	}
	var out []DeptStat
	for _, a := range m {
		a.st.People = len(a.passed)
		for _, mods := range a.passed {
			if len(mods) == len(Modules) {
				a.st.Complete++
			}
		}
		if a.n > 0 {
			a.st.AvgScore = a.sum / a.n
		}
		out = append(out, a.st)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Department < out[j].Department })
	return out
}

// Recipient of an exercise.
type Recipient struct{ Address, Department string }

// Exercise is a planned phishing-awareness exercise.
type Exercise struct {
	ID         string
	MandateID  string
	Template   string
	Recipients []Recipient
	Tokens     map[string]string // token → address; links carry only the token
	Marker     string            // header every message carries: X-GHOST-Exercise
}

// Outcome of one recipient.
type Outcome struct {
	Address, Department string
	Clicked, Reported   bool
}

// Templates of exercise messages: plausible, harmless, never impersonating
// a real outside organisation.
var Templates = map[string]string{
	"livraison": "Un colis n'a pas pu être livré. Consultez le suivi : {lien}",
	"rh":        "Le nouveau planning des congés est disponible : {lien}",
}

// MailboxAsset is how a recipient appears in a mandate's scope.
func MailboxAsset(addr string) string { return "mailbox:" + strings.ToLower(addr) }

// Plan checks the mandate and builds the exercise and its L3 action
// request. The signatures are checked by the mandate validator and the
// request by the decision point; Plan refuses early what they would refuse.
func Plan(m model.Mandate, template string, recipients []Recipient, requestedBy, justification string, now time.Time) (Exercise, model.ActionRequest, error) {
	var zero model.ActionRequest
	if !m.ActiveAt(now) {
		return Exercise{}, zero, errors.New("awareness: mandate not active")
	}
	if len(m.Signatories) == 0 {
		return Exercise{}, zero, errors.New("awareness: mandate not signed")
	}
	if m.MaxLevel < model.L3 {
		return Exercise{}, zero, errors.New("awareness: an exercise is an L3 action, the mandate stops below")
	}
	if _, ok := Templates[template]; !ok {
		return Exercise{}, zero, fmt.Errorf("awareness: unknown template %q", template)
	}
	if len(recipients) == 0 || strings.TrimSpace(justification) == "" {
		return Exercise{}, zero, errors.New("awareness: recipients and justification are required")
	}
	in, out := map[string]bool{}, map[string]bool{}
	for _, a := range m.AssetIDs {
		in[strings.ToLower(a)] = true
	}
	for _, a := range m.Exclusions {
		out[strings.ToLower(a)] = true
	}
	ex := Exercise{MandateID: m.ID, Template: template, Tokens: map[string]string{}}
	var targets []string
	for _, r := range recipients {
		a := MailboxAsset(r.Address)
		if !in[a] || out[a] {
			return Exercise{}, zero, fmt.Errorf("awareness: %s is not in the signed list of recipients", r.Address)
		}
		tok, err := token()
		if err != nil {
			return Exercise{}, zero, err
		}
		ex.Tokens[tok] = r.Address
		ex.Recipients = append(ex.Recipients, r)
		targets = append(targets, a)
	}
	id, err := token()
	if err != nil {
		return Exercise{}, zero, err
	}
	ex.ID, ex.Marker = "exo-"+id[:12], "exo-"+id[:12]
	req := model.ActionRequest{ID: ex.ID, MandateID: m.ID, Engine: "awareness", Technique: "phishing-exercise",
		RequestedBy: requestedBy, Targets: targets, Level: model.L3, Justification: justification, CreatedAt: now,
		Params: map[string]string{"template": template, "recipients": fmt.Sprint(len(targets))}}
	return ex, req, nil
}

func token() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// Record turns the exercise's tracked events into outcomes: clicks carry
// the link token, reports the address of whoever used the report button.
// Unknown tokens are ignored.
func Record(ex Exercise, clickedTokens, reportedBy []string) []Outcome {
	dept := map[string]string{}
	for _, r := range ex.Recipients {
		dept[r.Address] = r.Department
	}
	o := map[string]*Outcome{}
	for _, r := range ex.Recipients {
		o[r.Address] = &Outcome{Address: r.Address, Department: r.Department}
	}
	for _, t := range clickedTokens {
		if a, ok := ex.Tokens[t]; ok {
			o[a].Clicked = true
		}
	}
	for _, a := range reportedBy {
		if x, ok := o[a]; ok {
			x.Reported = true
		}
	}
	var out []Outcome
	for _, r := range ex.Recipients {
		out = append(out, *o[r.Address])
	}
	return out
}
