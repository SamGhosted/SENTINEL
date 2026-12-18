// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package mockaudit

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/cabinet"
	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
	"github.com/SamGhosted/SENTINEL/ghost/internal/gouvernance"
)

var now = time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC)

// labOrg is the fictitious laboratory organisation: a document set that
// covers every control, interviews of the five roles, a site visit.
func labOrg() Audit {
	byChapter := map[string][]string{}
	for _, c := range gouvernance.AnnexA {
		ch := chapter(c.ID)
		byChapter[ch] = append(byChapter[ch], c.ID)
	}
	a := Audit{Format: Format, Organisation: "Laboratoire Exemple SAS", Scope: "siège et SI de production", Date: "2026-11-28", Auditors: []string{"alice"},
		Assessments: map[string]Assessment{}, Exclusions: map[string]string{"8.30": "aucun développement externalisé (code produit en interne uniquement)"}}
	titles := map[string]string{"5": "Politique et procédures organisationnelles", "6": "Procédures RH sécurité", "7": "Règlement de sécurité physique", "8": "Référentiel technique de sécurité"}
	for ch, ids := range byChapter {
		for i := 0; i < len(ids); i += 6 {
			end := min(i+6, len(ids))
			a.Documents = append(a.Documents, Document{ID: "DOC-" + ch + "-" + ids[i], Title: titles[ch] + " (" + ids[i] + " à " + ids[end-1] + ")", Version: "1.0",
				Owner: "rssi", ValidUntil: "2027-06-30", ReviewEvery: 365, LastReview: "2026-01-15", Controls: ids[i:end]})
		}
	}
	a.Documents = append(a.Documents, Document{ID: "DOC-OLD", Title: "Ancienne charte", Version: "0.9", Owner: "rh", ValidUntil: "2025-12-31", Controls: []string{"5.10"}})
	for _, role := range Roles {
		iv := Interview{Role: role, Interviewee: "responsable " + role, Date: "2026-11-20", Auditor: "alice"}
		for _, q := range Grid(role) {
			an := Answer{Question: q.ID, Answer: "oui", Evidence: []string{a.Documents[0].ID}}
			switch q.ID {
			case "RH-03":
				an = Answer{Question: q.ID, Answer: "partiel", Comment: "comptes retirés sous 8 jours"}
			case "IT-10":
				an = Answer{Question: q.ID, Answer: "non", Comment: "restauration jamais testée"}
			}
			iv.Answers = append(iv.Answers, an)
		}
		a.Interviews = append(a.Interviews, iv)
	}
	a.Visits = []Visit{{Site: "siège", Date: "2026-11-21", Auditor: "alice", Notes: []VisitNote{
		{Text: "badges et registre des visiteurs en place", Controls: []string{"7.2"}, Positive: true},
		{Text: "porte de la salle serveur ouverte", Controls: []string{"7.3"}},
	}}}
	return a
}

func vulnSet(t *testing.T, high bool) finding.Set {
	t.Helper()
	var fs []finding.Finding
	if high {
		f, err := finding.New(finding.Draft{Engine: "pkgvuln", Technique: "authenticated-package-review", Target: "host:srv1", Rule: "CVE-2026-0001", Title: "CVE-2026-0001 in openssl",
			Key: "openssl", Severity: finding.High, Confidence: finding.Confirmed, EvidenceOf: finding.Evidence{Ref: finding.Ref(strings.Repeat("a", 64), "/v/0"), SHA256: strings.Repeat("b", 64)},
			ObservedAt: "2026-11-27T10:00:00Z"})
		if err != nil {
			t.Fatal(err)
		}
		fs = append(fs, f)
	}
	s, err := finding.NewSet(finding.Source{Engine: "pkgvuln", Technique: "authenticated-package-review", Targets: []string{"host:srv1"}, Basis: strings.Repeat("c", 64)},
		finding.Batch{Findings: fs, Complete: true})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// TestLabOrgEndCriterion: the 93 controls are assessed, each applicable
// one with documentary or technical evidence, and the gap report and the
// action plan are produced.
func TestLabOrgEndCriterion(t *testing.T) {
	a := labOrg()
	if err := a.Check(); err != nil {
		t.Fatal(err)
	}
	r := Evaluate(a, FromSets([]finding.Set{vulnSet(t, true)}), now)
	if len(r.Controls) != 93 {
		t.Fatalf("%d controls", len(r.Controls))
	}
	if u := Uncovered(r); len(u) != 0 {
		t.Fatalf("without evidence: %v", u)
	}
	by := map[string]ControlResult{}
	for _, c := range r.Controls {
		by[c.ID] = c
		if c.Conformity == NotAssessed {
			t.Errorf("%s not assessed", c.ID)
		}
	}
	if by["8.30"].Conformity != NotApplicable || by["8.8"].Grade != Major || by["8.13"].Grade != Minor || by["6.5"].Conformity != PartlyConform ||
		by["7.3"].Conformity != PartlyConform || by["5.1"].Conformity != Conform || !strings.Contains(strings.Join(by["5.10"].Gaps, " "), "expiré") {
		t.Fatalf("8.30 %s, 8.8 %s, 8.13 %s %s, 6.5 %s, 7.3 %s, 5.1 %s, 5.10 %v", by["8.30"].Conformity, by["8.8"].Grade, by["8.13"].Conformity, by["8.13"].Grade,
			by["6.5"].Conformity, by["7.3"].Conformity, by["5.1"].Conformity, by["5.10"].Gaps)
	}
	if r.Readiness.Majors != 1 || !strings.HasPrefix(r.Readiness.Level, "non prêt") {
		t.Fatalf("%+v", r.Readiness)
	}
	if len(r.Plan) == 0 || r.Plan[0].Control != "8.8" {
		t.Fatalf("plan: %+v", r.Plan)
	}
	rep := Report(a, r, nil)
	for _, want := range []string{"## Écarts par chapitre et par mesure", "### 8 Mesures technologiques", "**8.8 Gestion des vulnérabilités techniques** : partiellement conforme — non-conformité majeure",
		"## Plan d'action vers la certification", "21.2.c continuité", "DOC-OLD"} {
		if !strings.Contains(rep, want) {
			t.Errorf("report misses %q", want)
		}
	}
	// The auditor's decision overrides the suggestion.
	a.Assessments["8.13"] = Assessment{Conformity: NotConform, Grade: Major, Justification: "aucune restauration testée depuis 2024", Auditor: "alice"}
	r2 := Evaluate(a, FromSets([]finding.Set{vulnSet(t, true)}), now)
	for _, c := range r2.Controls {
		if c.ID == "8.13" && (c.Suggested || c.Grade != Major) {
			t.Fatalf("%+v", c)
		}
	}
	// Six months later: vulnerabilities fixed, restoration tested.
	later := labOrg()
	later.Date = "2027-05-28"
	later.Interviews[1].Answers = nil
	for _, q := range Grid("informatique") {
		later.Interviews[1].Answers = append(later.Interviews[1].Answers, Answer{Question: q.ID, Answer: "oui", Evidence: []string{"DOC-5-5.1"}})
	}
	r3 := Evaluate(later, FromSets([]finding.Set{vulnSet(t, false)}), now.AddDate(0, 6, 0))
	p := Compare(r2, r3)
	if p.Percent[1] <= p.Percent[0] || p.Chapters["8"][1] <= p.Chapters["8"][0] {
		t.Fatalf("progress %+v", p)
	}
	better := false
	for _, c := range p.Changes {
		better = better || c.Control == "8.8" && c.Better
	}
	if !better || !strings.Contains(Report(later, r3, &p), "## Progrès depuis l'audit à blanc précédent") {
		t.Fatalf("changes %+v", p.Changes)
	}
	// Sealed deliverables.
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	ds, err := Deliverables(a, r2, nil, priv, now)
	if err != nil || len(ds) != 4 {
		t.Fatal(err)
	}
	for _, d := range ds {
		sj, _ := json.Marshal(d.Seal)
		if _, err := cabinet.Verify(d.Body, sj, pub); err != nil {
			t.Fatalf("%s: %v", d.Name, err)
		}
	}
	if !strings.Contains(string(ds[2].Body), "8.30") {
		t.Fatal("SoA")
	}
}

func TestCheckRefuses(t *testing.T) {
	for name, mut := range map[string]func(*Audit){
		"unknown control":       func(a *Audit) { a.Documents[0].Controls = []string{"9.1"} },
		"exclusion unjustified": func(a *Audit) { a.Exclusions["5.1"] = " " },
		"na unjustified":        func(a *Audit) { a.Assessments["5.1"] = Assessment{Conformity: NotApplicable, Auditor: "x"} },
		"gap ungraded":          func(a *Audit) { a.Assessments["5.1"] = Assessment{Conformity: NotConform, Auditor: "x"} },
		"unknown question":      func(a *Audit) { a.Interviews[0].Answers[0].Question = "X-1" },
		"unknown evidence":      func(a *Audit) { a.Interviews[0].Answers[0].Evidence = []string{"NOPE"} },
	} {
		a := labOrg()
		mut(&a)
		if a.Check() == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestGridsCoverAnnexA(t *testing.T) {
	seen := map[string]bool{}
	for _, q := range Grids {
		for _, c := range q.Controls {
			seen[c] = true
		}
	}
	for _, c := range gouvernance.AnnexA {
		if !seen[c.ID] {
			t.Errorf("no interview question for %s", c.ID)
		}
	}
}

func TestReminders(t *testing.T) {
	a := labOrg()
	rs := Reminders(a, now, 30)
	if len(rs) != 1 || rs[0].Document != "DOC-OLD" || rs[0].Why != "document expiré" {
		t.Fatalf("%+v", rs)
	}
	rs = Reminders(a, time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC), 30)
	if len(rs) < 2 {
		t.Fatalf("review due not reminded: %+v", rs)
	}
}

type down struct{}

func (down) Append(context.Context, audit.Event) (audit.Entry, error) {
	return audit.Entry{}, errors.New("down")
}

func TestEvidenceStore(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	_ = pub
	sg, _ := audit.NewEd25519Signer(priv)
	led, err := audit.OpenFileLedger(filepath.Join(t.TempDir(), "l"), audit.Options{Signer: sg})
	if err != nil {
		t.Fatal(err)
	}
	defer led.Close()
	key := make([]byte, 32)
	rand.Read(key)
	dir := t.TempDir()
	st, _ := OpenStore(dir, key, led)
	d := Document{ID: "DOC-1", Title: "Politique", Version: "1.0", Owner: "rssi", Controls: []string{"5.1"}}
	if d.SHA256, err = st.Put(context.Background(), d, []byte("Politique de sécurité v1"), "alice"); err != nil {
		t.Fatal(err)
	}
	b, err := st.Get(context.Background(), d, "auditeur", "audit à blanc")
	if err != nil || string(b) != "Politique de sécurité v1" {
		t.Fatal(err)
	}
	if _, err := st.Get(context.Background(), d, "auditeur", ""); err == nil {
		t.Fatal("access without reason")
	}
	stale := d
	stale.SHA256 = strings.Repeat("0", 64)
	if _, err := st.Get(context.Background(), stale, "a", "r"); err == nil {
		t.Fatal("other version accepted")
	}
	st2, _ := OpenStore(t.TempDir(), key, down{})
	if _, err := st2.Put(context.Background(), d, []byte("x"), "alice"); err == nil {
		t.Fatal("kept without journal")
	}
	if ents, _ := os.ReadDir(st2.dir); len(ents) != 0 {
		t.Fatal("written without journal")
	}
}

// TestExampleFile: the example of the documentation is a valid audit file.
func TestExampleFile(t *testing.T) {
	b, err := os.ReadFile("testdata/lab-org.json")
	if err != nil {
		t.Fatal(err)
	}
	var a Audit
	if err := json.Unmarshal(b, &a); err != nil {
		t.Fatal(err)
	}
	if err := a.Check(); err != nil {
		t.Fatal(err)
	}
}
