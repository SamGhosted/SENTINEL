// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package conformite

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/confaudit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/orgaudit"
)

// Compliance with evidence (B33): for each control, its proofs, their
// nature, owner, period, sources, status and gaps, in a report dated and
// reproducible (same inputs and date, same digest).

// ProofKind distinguishes what a proof is worth.
type ProofKind string

const (
	Observed  ProofKind = "observée"     // GHOST read it (configuration collected)
	Declared  ProofKind = "déclarée"     // an answer of the client, evidence named or not
	Imported  ProofKind = "import tiers" // a third party's report or attestation
	Estimated ProofKind = "estimation"   // a judgement, not a measure
)

// Proof is one element supporting (or not) a control.
type Proof struct {
	Kind     ProofKind `json:"kind"`
	Text     string    `json:"text"`
	Source   string    `json:"source"`
	Date     string    `json:"date"` // YYYY-MM-DD, of the observation or declaration
	Supports bool      `json:"supports"`
	Stale    bool      `json:"stale,omitempty"` // older than the period
}

// Options of a dated report.
type Options struct {
	At         time.Time          // date of the report; inputs dated after it are left out
	PeriodDays int                // a proof older than this, at At, is stale (default 365)
	Owners     map[string]string  // control ID → owner
	Imported   map[string][]Proof // control ID → third-party proofs
	Extra      map[string]bool    // domain → pass (as Evaluate)
}

// ControlLine is one control of a dated report.
type ControlLine struct {
	ID      string   `json:"id"`
	Title   string   `json:"title"`
	Status  string   `json:"status"`
	Owner   string   `json:"owner"`
	Period  string   `json:"period"` // dates of the proofs used
	Sources []string `json:"sources"`
	Proofs  []Proof  `json:"proofs"`
	Gaps    []string `json:"gaps"`
}

// Dated is a reproducible report.
type Dated struct {
	Framework string         `json:"framework"`
	At        string         `json:"at"`
	Inputs    []string       `json:"inputs"` // digests of the inputs used
	Lines     []ControlLine  `json:"lines"`
	Counts    map[string]int `json:"counts"`
	Digest    string         `json:"digest"`
}

func dayOf(s string) (time.Time, bool) {
	for _, f := range []string{time.RFC3339, "2006-01-02"} {
		if t, err := time.Parse(f, s); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

// Report builds the dated report of framework at opt.At.
func Report(framework string, org *orgaudit.Report, conf []confaudit.Report, opt Options) Dated {
	if opt.PeriodDays <= 0 {
		opt.PeriodDays = 365
	}
	at := opt.At.UTC().Truncate(24 * time.Hour).Add(24*time.Hour - time.Second)
	d := Dated{Framework: framework, At: at.Format("2006-01-02"), Counts: map[string]int{}, Inputs: []string{}}
	oldest := at.AddDate(0, 0, -opt.PeriodDays)
	answers := map[string]orgaudit.Result{}
	orgDate := ""
	if org != nil {
		if t, ok := dayOf(org.Date); !ok || !t.After(at) {
			orgDate = org.Date
			d.Inputs = append(d.Inputs, "orgaudit:"+org.AnswersSHA)
			for _, r := range org.Results {
				answers[r.ID] = r
			}
		}
	}
	type obs struct {
		pass bool
		text string
		host string
		date string
	}
	byDomain := map[string][]obs{}
	for _, r := range conf {
		t, ok := dayOf(r.CollectedAt)
		if ok && t.After(at) {
			continue
		}
		d.Inputs = append(d.Inputs, "confaudit:"+r.Host+":"+r.ExportSHA)
		for _, x := range r.Results {
			if x.Status == confaudit.Pass || x.Status == confaudit.Fail {
				byDomain[x.Domain] = append(byDomain[x.Domain], obs{x.Status == confaudit.Pass, x.TitleFR, r.Host, r.CollectedAt})
			}
		}
	}
	sort.Strings(d.Inputs)
	stale := func(date string) bool {
		t, ok := dayOf(date)
		return !ok || t.Before(oldest)
	}
	for _, req := range Requirements(framework) {
		l := ControlLine{ID: req.ID, Title: req.Title, Owner: opt.Owners[req.ID], Proofs: []Proof{}, Gaps: []string{}, Sources: []string{}}
		if l.Owner == "" {
			l.Owner = "non désigné"
			l.Gaps = append(l.Gaps, "aucun propriétaire désigné")
		}
		for _, q := range req.Questions {
			a, ok := answers[q]
			if !ok || a.Answer == orgaudit.Unknown || a.Answer == orgaudit.NA {
				continue
			}
			text := a.Title
			if a.Verified {
				text += " (preuve citée : " + a.Evidence + ")"
			} else if a.Answer == orgaudit.Yes {
				text += " (sans preuve citée)"
			}
			l.Proofs = append(l.Proofs, Proof{Kind: Declared, Text: text, Source: "questionnaire organisationnel", Date: orgDate,
				Supports: a.Answer == orgaudit.Yes, Stale: stale(orgDate)})
		}
		for _, dom := range req.Domains {
			for _, o := range byDomain[dom] {
				l.Proofs = append(l.Proofs, Proof{Kind: Observed, Text: o.host + " : " + o.text, Source: "revue de configuration " + o.host,
					Date: o.date, Supports: o.pass, Stale: stale(o.date)})
			}
			if ok, has := opt.Extra[dom]; has {
				l.Proofs = append(l.Proofs, Proof{Kind: Observed, Text: "contrôle " + dom, Source: "contrôle GHOST", Date: d.At, Supports: ok})
			}
		}
		l.Proofs = append(l.Proofs, opt.Imported[req.ID]...)
		good, bad, observed := 0, 0, 0
		first, last := "", ""
		srcs := map[string]bool{}
		for _, p := range l.Proofs {
			srcs[p.Source] = true
			if p.Date != "" && (first == "" || p.Date < first) {
				first = p.Date
			}
			if p.Date > last {
				last = p.Date
			}
			if p.Stale {
				l.Gaps = append(l.Gaps, "preuve trop ancienne : "+p.Text)
				continue
			}
			if p.Supports {
				good++
				if p.Kind == Observed || p.Kind == Imported {
					observed++
				}
			} else {
				bad++
				l.Gaps = append(l.Gaps, p.Text)
			}
		}
		for s := range srcs {
			l.Sources = append(l.Sources, s)
		}
		sort.Strings(l.Sources)
		if first != "" {
			l.Period = first[:min(10, len(first))] + " → " + last[:min(10, len(last))]
		}
		switch {
		case good+bad == 0:
			l.Status = NotAssessed
			l.Gaps = append(l.Gaps, "aucune preuve")
		case bad == 0:
			l.Status = Covered
			if observed == 0 {
				l.Gaps = append(l.Gaps, "couvert sur déclaration seulement : aucune preuve observée ni attestation")
			}
		case good == 0:
			l.Status = Gap
		default:
			l.Status = Partial
		}
		d.Lines = append(d.Lines, l)
		d.Counts[l.Status]++
	}
	b, _ := json.Marshal(struct {
		F, A string
		I    []string
		L    []ControlLine
	}{d.Framework, d.At, d.Inputs, d.Lines})
	h := sha256.Sum256(b)
	d.Digest = hex.EncodeToString(h[:])
	return d
}

// Markdown renders the report.
func (d Dated) Markdown(org string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Conformité %s — %s, au %s\n\n", strings.ToUpper(d.Framework), org, d.At)
	fmt.Fprintf(&b, "Empreinte du rapport : `%s` (mêmes entrées et même date : même empreinte).\n\n", d.Digest)
	fmt.Fprintf(&b, "Couverts : %d · partiels : %d · écarts : %d · non évalués : %d\n\n", d.Counts[Covered], d.Counts[Partial], d.Counts[Gap], d.Counts[NotAssessed])
	b.WriteString("Nature des preuves : *observée* (lue par GHOST), *déclarée* (réponse du client), *import tiers* (attestation d'un tiers), *estimation* (jugement).\n\n")
	for _, l := range d.Lines {
		fmt.Fprintf(&b, "## %s — %s\n\nStatut : **%s** · propriétaire : %s · période : %s\n\n", l.ID, l.Title, l.Status, l.Owner, orDash(l.Period))
		for _, p := range l.Proofs {
			mark := "✔"
			if !p.Supports {
				mark = "✘"
			}
			fmt.Fprintf(&b, "- %s [%s] %s — %s, %s\n", mark, p.Kind, p.Text, p.Source, orDash(p.Date))
		}
		if len(l.Gaps) > 0 {
			b.WriteString("\nLacunes :\n")
			for _, g := range l.Gaps {
				fmt.Fprintf(&b, "- %s\n", g)
			}
		}
		b.WriteString("\n")
	}
	return b.String()
}

func orDash(s string) string {
	if s == "" {
		return "—"
	}
	return s
}
