// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package cases

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/nis2"
)

// Proposal is a containment measure proposed for the case: a blue response
// already planned for one of its alerts (level L5, approval, automatic
// rollback); GHOST never applies it by itself.
type Proposal struct {
	Response string `json:"response"`
	Action   string `json:"action"`
	Target   string `json:"target"`
	Status   string `json:"status"`
}

// Incident is the case seen as an incident: the guide's progress, the NIS2
// deadlines (awareness = the case's opening), the containment proposals.
type Incident struct {
	Case      Case            `json:"case"`
	Playbook  *Playbook       `json:"playbook,omitempty"`
	Deadlines []nis2.Deadline `json:"deadlines"`
	Proposals []Proposal      `json:"proposals"`
	Progress  string          `json:"progress"` // "3/12 étapes"
}

// nis2Incident builds the register view of the case. Facts unknown stay
// nil: in doubt, the deadlines run.
func nis2Incident(c Case, pb *Playbook) nis2.Incident {
	in := nis2.Incident{ID: c.ID, Title: c.Title, AwareAt: c.Opened, Sent: map[string]time.Time{}, Exempt: map[string]string{}}
	if pb != nil && !pb.PersonalData {
		no := false
		in.PersonalData = &no
	}
	if c.Playbook != nil && pb != nil {
		for _, s := range pb.Steps {
			if st, ok := c.Playbook.Steps[s.ID]; ok && s.NIS2 != "" {
				switch st.State {
				case "done":
					in.Sent[s.NIS2] = st.At
				case "skipped":
					in.Exempt[s.NIS2] = st.Comment
				}
			}
		}
	}
	return in
}

// IncidentOf builds the incident view at now.
func IncidentOf(c Case, proposals []Proposal, now time.Time) Incident {
	inc := Incident{Case: c, Proposals: proposals}
	if inc.Proposals == nil {
		inc.Proposals = []Proposal{}
	}
	var pb *Playbook
	if c.Playbook != nil {
		if p, ok := PlaybookByID(c.Playbook.ID); ok {
			pb = &p
			done := 0
			for _, s := range p.Steps {
				if st := c.Playbook.Steps[s.ID]; st.State == "done" || st.State == "skipped" {
					done++
				}
			}
			inc.Progress = fmt.Sprintf("%d/%d étapes", done, len(p.Steps))
		}
	}
	inc.Playbook = pb
	inc.Deadlines = nis2.Deadlines(nis2Incident(c, pb), now)
	return inc
}

// Report writes the incident report (Markdown, French): facts, guide,
// evidence with their digests, timeline, deadlines, proposals. It is the
// source of the PDF export (E11) and goes with the authority drafts.
func Report(inc Incident, tl Timeline, org string, now time.Time) string {
	var s strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&s, f, a...); s.WriteByte('\n') }
	c := inc.Case
	w("# Rapport d'incident — %s", c.Title)
	w("")
	w("- Organisation : %s ; dossier %s ; gravité %s ; état %s", org, c.ID, c.Severity, c.Status)
	w("- Pris en compte le %s (UTC) par %s ; rapport établi le %s (UTC)", c.Opened.UTC().Format("02/01/2006 15:04"), c.Owner, now.UTC().Format("02/01/2006 15:04"))
	if len(c.Alerts) > 0 {
		w("- Alertes liées : %s", strings.Join(c.Alerts, ", "))
	}
	w("")
	if inc.Playbook != nil {
		w("## Guide suivi : %s (%s)", inc.Playbook.Title, inc.Progress)
		w("")
		for _, st := range inc.Playbook.Steps {
			box, detail := "[ ]", ""
			if x, ok := c.Playbook.Steps[st.ID]; ok && x.State != "todo" {
				box = map[string]string{"done": "[x]", "skipped": "[-]"}[x.State]
				detail = fmt.Sprintf(" — %s le %s", x.By, x.At.UTC().Format("02/01 15:04"))
				if x.Comment != "" {
					detail += " : " + x.Comment
				}
			}
			w("- %s **%s** — %s%s", box, st.Phase, st.Text, detail)
		}
		w("")
	}
	w("## Échéances de déclaration")
	w("")
	for _, d := range inc.Deadlines {
		due := "—"
		if !d.Due.IsZero() {
			due = d.Due.UTC().Format("02/01/2006 15:04")
		}
		w("- %s : %s (%s) %s", d.Label, d.State, due, d.Detail)
	}
	w("")
	w("## Mesures de confinement proposées")
	w("")
	if len(inc.Proposals) == 0 {
		w("Aucune réponse planifiée pour les alertes du dossier.")
	}
	for _, p := range inc.Proposals {
		w("- %s sur %s : %s (réponse %s ; niveau L5, approbation, retour arrière automatique)", p.Action, p.Target, p.Status, p.Response)
	}
	w("")
	w("## Preuves et chaîne de conservation")
	w("")
	arts := append([]Artifact(nil), c.Artifacts...)
	sort.Slice(arts, func(i, j int) bool { return arts[i].CollectedAt.Before(arts[j].CollectedAt) })
	for _, a := range arts {
		origin := a.Source
		if a.Origin != "" {
			origin = a.Origin + " (outil " + a.Tool + ")"
		}
		w("- %s — %s, %s, %d octets, SHA-256 %s, collecté par %s le %s", a.ID, a.Label, origin, a.Size, a.Digest, a.CollectedBy, a.CollectedAt.UTC().Format("02/01/2006 15:04"))
	}
	if len(arts) == 0 {
		w("Aucune preuve collectée.")
	}
	w("")
	w("## Chronologie")
	w("")
	for _, it := range tl.Items {
		w("- %s — %s : %s", it.At.UTC().Format("02/01 15:04:05"), it.Kind, it.Summary)
	}
	if tl.Truncated {
		w("- … (chronologie tronquée)")
	}
	return s.String()
}

// Drafts prepares the declarations to the authorities (ANSSI, and the
// CNIL when personal data may be touched) from the NIS2 module.
func Drafts(inc Incident, org string, now time.Time) map[string]string {
	reg := nis2.New(org, "ANSSI (CERT-FR)", "CNIL")
	in := nis2Incident(inc.Case, inc.Playbook)
	out := map[string]string{}
	for _, d := range inc.Deadlines {
		if d.State == "done" || d.State == "exempt" {
			continue
		}
		if txt, _, err := nis2.Draft(reg, in, d.Kind, now); err == nil {
			out[d.Kind] = txt
		}
	}
	return out
}
