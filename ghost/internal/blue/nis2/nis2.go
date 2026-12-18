// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package nis2 helps an essential or important entity meet the incident
// reporting duty of the NIS2 directive (Directive (EU) 2022/2555, article 23)
// and, when personal data is involved, the GDPR breach notification
// (Regulation (EU) 2016/679, article 33). See docs/ghost/BLUE-NIS2.md.
//
// It keeps an incident register, computes the legal deadlines from the
// moment the entity became aware of the incident, tells what is due, late or
// done, and drafts each report in French with every missing element marked
// "À COMPLÉTER". It never sends anything: the entity submits the reports to
// its national authority (in France, ANSSI) and to the data protection
// authority (in France, CNIL) itself, then records the sending.
//
// Whether an incident is "significant" is a legal judgement: Assess gives
// the criteria of article 23(3) that the facts meet, never a final answer.
// The package has no clock and no network access.
package nis2

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

// RegisterFormat identifies the register file.
const RegisterFormat = "ghost.nis2.register.v1"

// Report kinds.
const (
	EarlyWarning = "early-warning" // 24 h after awareness (art. 23(4)(a))
	Notification = "notification"  // 72 h after awareness (art. 23(4)(b))
	Final        = "final"         // one month after the notification (art. 23(4)(d))
	GDPR         = "gdpr"          // 72 h after awareness, if personal data (RGPD art. 33)
)

// Incident is one entry of the register.
type Incident struct {
	ID          string    `json:"id"`
	Title       string    `json:"title"`
	AwareAt     time.Time `json:"aware_at"` // when the entity became aware
	Description string    `json:"description"`
	// Facts used by the significance criteria (nil = not known yet).
	SevereDisruption *bool  `json:"severe_disruption"` // severe operational disruption of the services
	FinancialLoss    *bool  `json:"financial_loss"`    // significant financial loss for the entity
	HarmToOthers     *bool  `json:"harm_to_others"`    // considerable damage to other persons
	Malicious        *bool  `json:"malicious"`         // suspected unlawful or malicious act
	CrossBorder      *bool  `json:"cross_border"`      // impact in another Member State
	PersonalData     *bool  `json:"personal_data"`     // personal data breach (GDPR)
	Severity         string `json:"severity"`          // initial assessment of severity and impact
	Indicators       string `json:"indicators"`        // indicators of compromise, if available
	RootCause        string `json:"root_cause"`        // type of threat or root cause
	Measures         string `json:"measures"`          // mitigation applied and ongoing
	Handled          bool   `json:"handled"`           // the incident is over
	// Sent records the reports actually submitted (kind -> time).
	Sent map[string]time.Time `json:"sent"`
	// Exempt records reports judged not required, with the reason (kind -> reason).
	Exempt map[string]string `json:"exempt"`
}

// Register is the file the entity keeps.
type Register struct {
	Format    string     `json:"format"`
	Entity    string     `json:"entity"`
	Authority string     `json:"authority"` // e.g. "ANSSI (CERT-FR)"
	DPA       string     `json:"dpa"`       // e.g. "CNIL"
	Incidents []Incident `json:"incidents"`
}

// Parse decodes a register (unknown fields refused).
func Parse(raw []byte) (Register, error) {
	var r Register
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		return Register{}, fmt.Errorf("nis2: not a register: %w", err)
	}
	if r.Format != RegisterFormat || strings.TrimSpace(r.Entity) == "" {
		return Register{}, errors.New("nis2: format must be " + RegisterFormat + " and the entity named")
	}
	seen := map[string]bool{}
	for _, in := range r.Incidents {
		if in.ID == "" || seen[in.ID] || in.AwareAt.IsZero() {
			return Register{}, fmt.Errorf("nis2: incident %q: unique id and aware_at required", in.ID)
		}
		seen[in.ID] = true
	}
	return r, nil
}

// New returns an empty register.
func New(entity, authority, dpa string) Register {
	return Register{Format: RegisterFormat, Entity: entity, Authority: authority, DPA: dpa, Incidents: []Incident{}}
}

// Find returns the incident with that id.
func (r *Register) Find(id string) (*Incident, error) {
	for i := range r.Incidents {
		if r.Incidents[i].ID == id {
			return &r.Incidents[i], nil
		}
	}
	return nil, fmt.Errorf("nis2: no incident %q", id)
}

// Assessment lists the significance criteria met (art. 23(3)).
type Assessment struct {
	Likely  bool     `json:"likely_significant"`
	Met     []string `json:"criteria_met"`
	Unknown []string `json:"criteria_unknown"`
}

// Assess applies the criteria of article 23(3). It is an aid, not a
// decision: the entity (and its counsel) decides.
func Assess(in Incident) Assessment {
	var a Assessment
	check := func(v *bool, label string) {
		switch {
		case v == nil:
			a.Unknown = append(a.Unknown, label)
		case *v:
			a.Met = append(a.Met, label)
		}
	}
	check(in.SevereDisruption, "perturbation opérationnelle grave des services")
	check(in.FinancialLoss, "perte financière importante pour l'entité")
	check(in.HarmToOthers, "dommages matériels ou moraux considérables causés à d'autres personnes")
	a.Likely = len(a.Met) > 0
	return a
}

// Deadline is one report and its due time.
type Deadline struct {
	Kind   string    `json:"kind"`
	Label  string    `json:"label"`
	Due    time.Time `json:"due"`    // zero when it depends on a report not yet sent
	State  string    `json:"state"`  // done, exempt, late, due, waiting
	Detail string    `json:"detail"` // e.g. the time left
}

var labels = map[string]string{
	EarlyWarning: "Alerte précoce (24 h)",
	Notification: "Notification d'incident (72 h)",
	Final:        "Rapport final (1 mois après la notification)",
	GDPR:         "Notification de violation de données (72 h, RGPD)",
}

// Deadlines computes the reports due for an incident at time now. Reports
// under NIS2 apply when the incident is likely significant or its
// significance is not yet known (in doubt, the deadlines run); the GDPR
// report applies when personal data is involved or not yet known.
func Deadlines(in Incident, now time.Time) []Deadline {
	a := Assess(in)
	var out []Deadline
	add := func(kind string, due time.Time) {
		d := Deadline{Kind: kind, Label: labels[kind], Due: due}
		if t, ok := in.Sent[kind]; ok {
			d.State, d.Detail = "done", "envoyé le "+t.Format("2006-01-02 15:04 MST")
			if !due.IsZero() && t.After(due) {
				d.Detail += " (après l'échéance)"
			}
		} else if reason, ok := in.Exempt[kind]; ok {
			d.State, d.Detail = "exempt", reason
		} else if due.IsZero() {
			d.State, d.Detail = "waiting", "l'échéance part de l'envoi de la notification"
		} else if now.After(due) {
			d.State, d.Detail = "late", "en retard de "+human(now.Sub(due))
		} else {
			d.State, d.Detail = "due", "reste "+human(due.Sub(now))
		}
		out = append(out, d)
	}
	if a.Likely || len(a.Unknown) > 0 {
		add(EarlyWarning, in.AwareAt.Add(24*time.Hour))
		add(Notification, in.AwareAt.Add(72*time.Hour))
		var fin time.Time
		if t, ok := in.Sent[Notification]; ok {
			fin = t.AddDate(0, 1, 0)
		}
		add(Final, fin)
	}
	if in.PersonalData == nil || *in.PersonalData {
		add(GDPR, in.AwareAt.Add(72*time.Hour))
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Due.IsZero() != out[j].Due.IsZero() {
			return !out[i].Due.IsZero()
		}
		return out[i].Due.Before(out[j].Due)
	})
	return out
}

func human(d time.Duration) string {
	if d < 0 {
		d = -d
	}
	h := int(d.Hours())
	if h >= 48 {
		return fmt.Sprintf("%d jours %d h", h/24, h%24)
	}
	return fmt.Sprintf("%d h %02d min", h, int(d.Minutes())%60)
}
