// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package mockaudit is the mock certification audit (evolution E26,
// docs/ghost/AUDIT-A-BLANC.md): evidence attached to ISO/IEC 27001 Annex A
// controls (and to NIS2 and national references), automatic evidence from
// GHOST's technical results, interview grids and site visit reports, the
// assessment of each of the 93 controls as a certification auditor would
// (conformity, major and minor nonconformities, observations), an action
// plan towards certification, readiness, comparison of two mock audits and
// a sealed report with the updated statement of applicability.
//
// A mock audit prepares a certification; it is not one. Certification
// belongs to an accredited body.
package mockaudit

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/gouvernance"
)

// Format names a mock audit file.
const Format = "ghost.mockaudit.v1"

// Conformity of a control.
const (
	Conform       = "conforme"
	PartlyConform = "partiellement conforme"
	NotConform    = "non conforme"
	NotApplicable = "non applicable"
	NotAssessed   = "non évalué"
)

// Gap grades, as in a certification audit.
const (
	Major       = "non-conformité majeure"
	Minor       = "non-conformité mineure"
	Observation = "observation"
)

// Document is a piece of documentary evidence (policy, procedure, minutes,
// screenshot, export). Its content is kept in the evidence store.
type Document struct {
	ID          string   `json:"id"`
	Title       string   `json:"title"`
	Version     string   `json:"version"`
	Owner       string   `json:"owner"`
	ValidUntil  string   `json:"valid_until,omitempty"` // YYYY-MM-DD
	ReviewEvery int      `json:"review_every_days,omitempty"`
	LastReview  string   `json:"last_review,omitempty"` // YYYY-MM-DD
	Controls    []string `json:"controls"`              // Annex A IDs ("5.1")
	Refs        []string `json:"refs,omitempty"`        // other frameworks: "NIS2 21.2.a", "ANSSI hygiène 1"
	SHA256      string   `json:"sha256,omitempty"`      // of the stored content
}

// Answer of an interview question.
type Answer struct {
	Question string   `json:"question"`
	Answer   string   `json:"answer"` // oui, partiel, non, sans objet
	Comment  string   `json:"comment,omitempty"`
	Evidence []string `json:"evidence,omitempty"` // document IDs
}

// Interview is one interview (a role, a process).
type Interview struct {
	Role        string   `json:"role"` // direction, informatique, rh, achats
	Interviewee string   `json:"interviewee"`
	Date        string   `json:"date"`
	Auditor     string   `json:"auditor"`
	Answers     []Answer `json:"answers"`
}

// Observation of a site visit.
type VisitNote struct {
	Text     string   `json:"text"`
	Controls []string `json:"controls"`
	Positive bool     `json:"positive"`           // a good practice seen, else a gap
	Evidence []string `json:"evidence,omitempty"` // photos, documents
}

// Visit is a site visit report.
type Visit struct {
	Site    string      `json:"site"`
	Date    string      `json:"date"`
	Auditor string      `json:"auditor"`
	Notes   []VisitNote `json:"notes"`
}

// Assessment is the auditor's decision on a control (it overrides the
// suggestion computed from the evidence).
type Assessment struct {
	Conformity    string `json:"conformity"`
	Grade         string `json:"grade,omitempty"` // for partial or non conformity
	Justification string `json:"justification"`
	Auditor       string `json:"auditor"`
}

// Action of the plan towards certification.
type Action struct {
	ID      string `json:"id"`
	Control string `json:"control"`
	Gap     string `json:"gap"`
	What    string `json:"what"`
	Owner   string `json:"owner"`
	Due     string `json:"due"`    // YYYY-MM-DD
	Status  string `json:"status"` // à faire, en cours, fait
}

// Audit is the mock audit file the organisation and its auditor keep.
type Audit struct {
	Format       string                `json:"format"`
	Organisation string                `json:"organisation"`
	Scope        string                `json:"scope"`
	Date         string                `json:"date"`
	Auditors     []string              `json:"auditors"`
	Documents    []Document            `json:"documents"`
	Interviews   []Interview           `json:"interviews"`
	Visits       []Visit               `json:"visits"`
	Assessments  map[string]Assessment `json:"assessments"` // by control
	Exclusions   map[string]string     `json:"exclusions"`  // control -> justification (non applicable)
	Actions      []Action              `json:"actions"`
}

var (
	dateRe = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)
	idRe   = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
)

func controlSet() map[string]gouvernance.Control {
	m := map[string]gouvernance.Control{}
	for _, c := range gouvernance.AnnexA {
		m[c.ID] = c
	}
	return m
}

// Check validates the file.
func (a *Audit) Check() error {
	if a.Format != Format {
		return fmt.Errorf("mockaudit: format must be %s", Format)
	}
	if strings.TrimSpace(a.Organisation) == "" || !dateRe.MatchString(a.Date) {
		return errors.New("mockaudit: organisation and date (YYYY-MM-DD) are required")
	}
	cs := controlSet()
	known := func(id string) error {
		if _, ok := cs[id]; !ok {
			return fmt.Errorf("mockaudit: %q is not an Annex A control", id)
		}
		return nil
	}
	docs := map[string]bool{}
	for _, d := range a.Documents {
		if !idRe.MatchString(d.ID) || d.Title == "" || d.Owner == "" {
			return fmt.Errorf("mockaudit: document %q needs an ID, a title and an owner", d.ID)
		}
		if docs[d.ID] {
			return fmt.Errorf("mockaudit: document %q twice", d.ID)
		}
		docs[d.ID] = true
		for _, c := range d.Controls {
			if err := known(c); err != nil {
				return err
			}
		}
		for _, x := range []string{d.ValidUntil, d.LastReview} {
			if x != "" && !dateRe.MatchString(x) {
				return fmt.Errorf("mockaudit: document %s: date %q", d.ID, x)
			}
		}
	}
	for _, iv := range a.Interviews {
		if _, ok := gridByRole[iv.Role]; !ok {
			return fmt.Errorf("mockaudit: unknown interview role %q", iv.Role)
		}
		for _, an := range iv.Answers {
			if _, ok := questionByID[an.Question]; !ok {
				return fmt.Errorf("mockaudit: unknown question %q", an.Question)
			}
			switch an.Answer {
			case "oui", "partiel", "non", "sans objet":
			default:
				return fmt.Errorf("mockaudit: answer %q (oui, partiel, non, sans objet)", an.Answer)
			}
			for _, e := range an.Evidence {
				if !docs[e] {
					return fmt.Errorf("mockaudit: answer %s cites unknown document %q", an.Question, e)
				}
			}
		}
	}
	for _, v := range a.Visits {
		for _, n := range v.Notes {
			for _, c := range n.Controls {
				if err := known(c); err != nil {
					return err
				}
			}
		}
	}
	for c, x := range a.Assessments {
		if err := known(c); err != nil {
			return err
		}
		switch x.Conformity {
		case Conform, PartlyConform, NotConform, NotApplicable:
		default:
			return fmt.Errorf("mockaudit: %s: conformity %q", c, x.Conformity)
		}
		if x.Conformity == NotApplicable && strings.TrimSpace(x.Justification) == "" {
			return fmt.Errorf("mockaudit: %s non applicable without justification", c)
		}
		if (x.Conformity == NotConform || x.Conformity == PartlyConform) && x.Grade != Major && x.Grade != Minor && x.Grade != Observation {
			return fmt.Errorf("mockaudit: %s: a gap is graded major, minor or observation", c)
		}
		if x.Auditor == "" {
			return fmt.Errorf("mockaudit: %s: the assessment names its auditor", c)
		}
	}
	for c, j := range a.Exclusions {
		if err := known(c); err != nil {
			return err
		}
		if strings.TrimSpace(j) == "" {
			return fmt.Errorf("mockaudit: %s excluded without justification (ISO/IEC 27001 §6.1.3 d)", c)
		}
	}
	for _, x := range a.Actions {
		if err := known(x.Control); err != nil {
			return err
		}
		if x.Due != "" && !dateRe.MatchString(x.Due) {
			return fmt.Errorf("mockaudit: action %s: due date %q", x.ID, x.Due)
		}
	}
	return nil
}

// Reminder is a document due for review.
type Reminder struct {
	Document string `json:"document"`
	Owner    string `json:"owner"`
	Due      string `json:"due"`
	Why      string `json:"why"`
}

// Reminders lists documents expired or due for review within days (sent
// through the notification channels, E9).
func Reminders(a Audit, now time.Time, days int) []Reminder {
	var out []Reminder
	limit := now.AddDate(0, 0, days)
	for _, d := range a.Documents {
		if d.ValidUntil != "" {
			if t, err := time.Parse("2006-01-02", d.ValidUntil); err == nil && t.Before(limit) {
				why := "validité proche de son terme"
				if t.Before(now) {
					why = "document expiré"
				}
				out = append(out, Reminder{Document: d.ID, Owner: d.Owner, Due: d.ValidUntil, Why: why})
				continue
			}
		}
		if d.ReviewEvery > 0 && d.LastReview != "" {
			if t, err := time.Parse("2006-01-02", d.LastReview); err == nil {
				next := t.AddDate(0, 0, d.ReviewEvery)
				if next.Before(limit) {
					why := "revue à faire"
					if next.Before(now) {
						why = "revue en retard"
					}
					out = append(out, Reminder{Document: d.ID, Owner: d.Owner, Due: next.Format("2006-01-02"), Why: why})
				}
			}
		}
	}
	return out
}
