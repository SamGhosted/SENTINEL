// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package orgaudit is GHOST's organisational review (docs/ghost/AUDIT-ORGANISATIONNEL.md):
// the interview part of a professional audit, a questionnaire built on
// ISO/IEC 27001:2022 Annex A and the ANSSI hygiene guide. The client (or the
// auditor during interviews) answers each question and names the evidence
// seen; GHOST computes the maturity per domain and turns the gaps into
// common findings. An answer without evidence is "declared", not "verified",
// and an unanswered question is never counted as in place.
package orgaudit

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
)

// Formats.
const (
	AnswersFormat = "ghost.orgaudit.answers.v1"
	ReportFormat  = "ghost.orgaudit.v1"
	Engine        = "orgaudit"
	Technique     = "organisational-review"
	maxAnswers    = 4 << 20
)

// Level of a gap.
type Level string

const (
	Critical Level = "critical"
	High     Level = "high"
	Medium   Level = "medium"
	Low      Level = "low"
)

// Question is one control of the questionnaire.
type Question struct {
	ID          string   `json:"id"`
	Domain      string   `json:"domain"`
	Level       Level    `json:"level"`
	Title       string   `json:"title"`
	Text        string   `json:"text"`
	Refs        []string `json:"refs"`
	Risk        string   `json:"risk"`
	Remediation string   `json:"remediation"`
}

// Questions returns the questionnaire, sorted by ID.
func Questions() []Question {
	out := append([]Question(nil), questions...)
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Lookup returns the question with that ID.
func Lookup(id string) (Question, bool) {
	for _, q := range questions {
		if q.ID == id {
			return q, true
		}
	}
	return Question{}, false
}

// Answer values.
const (
	Yes     = "yes"
	Partial = "partial"
	No      = "no"
	NA      = "na"
	Unknown = "unknown"
)

// Answer to one question.
type Answer struct {
	Value    string `json:"value"`              // yes, partial, no, na, unknown
	Evidence string `json:"evidence,omitempty"` // document or observation seen by the auditor
	Comment  string `json:"comment,omitempty"`
}

// Answers is the file the client or auditor fills in.
type Answers struct {
	Format       string            `json:"format"`
	Organisation string            `json:"organisation"`
	Respondents  []string          `json:"respondents"`
	Date         string            `json:"date"` // RFC 3339 or YYYY-MM-DD
	Answers      map[string]Answer `json:"answers"`
}

// Template returns an answers file with every question set to unknown.
func Template(org string) Answers {
	a := Answers{Format: AnswersFormat, Organisation: org, Respondents: []string{}, Date: "", Answers: map[string]Answer{}}
	for _, q := range questions {
		a.Answers[q.ID] = Answer{Value: Unknown}
	}
	return a
}

// Result of one question.
type Result struct {
	Question
	Answer   string `json:"answer"`
	Verified bool   `json:"verified"` // evidence was named
	Evidence string `json:"evidence,omitempty"`
	Comment  string `json:"comment,omitempty"`
	Gap      bool   `json:"gap"`
}

// DomainScore is the maturity of one domain, 0 to 100.
type DomainScore struct {
	Domain string `json:"domain"`
	Score  int    `json:"score"`
	Gaps   int    `json:"gaps"`
}

// Report of the review.
type Report struct {
	Format       string        `json:"format"`
	Organisation string        `json:"organisation"`
	Respondents  []string      `json:"respondents"`
	Date         string        `json:"date"`
	AnswersSHA   string        `json:"answers_sha256"`
	Results      []Result      `json:"results"`
	Domains      []DomainScore `json:"domains"`
	Score        int           `json:"score"`
	Unanswered   int           `json:"unanswered"`
	Declared     int           `json:"declared_without_evidence"`
	Limits       []string      `json:"limits"`
}

func weight(l Level) float64 {
	switch l {
	case Critical:
		return 10
	case High:
		return 5
	case Medium:
		return 2
	}
	return 1
}

// Evaluate checks the answers and computes the report. Unknown question IDs
// and values are errors (fail closed); missing answers count as unknown.
func Evaluate(raw []byte) (Report, error) {
	if len(raw) == 0 || len(raw) > maxAnswers {
		return Report{}, errors.New("orgaudit: answers empty or too large")
	}
	var a Answers
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&a); err != nil {
		return Report{}, fmt.Errorf("orgaudit: not an answers file: %w", err)
	}
	if a.Format != AnswersFormat {
		return Report{}, fmt.Errorf("orgaudit: format must be %s", AnswersFormat)
	}
	if strings.TrimSpace(a.Organisation) == "" {
		return Report{}, errors.New("orgaudit: the answers name no organisation")
	}
	for id, ans := range a.Answers {
		if _, ok := Lookup(id); !ok {
			return Report{}, fmt.Errorf("orgaudit: unknown question %q", id)
		}
		switch ans.Value {
		case Yes, Partial, No, NA, Unknown:
		default:
			return Report{}, fmt.Errorf("orgaudit: %s: answer must be yes, partial, no, na or unknown", id)
		}
	}
	sum := sha256.Sum256(raw)
	r := Report{Format: ReportFormat, Organisation: a.Organisation, Respondents: a.Respondents, Date: a.Date, AnswersSHA: hex.EncodeToString(sum[:])}
	type acc struct {
		got, total float64
		gaps       int
	}
	dom := map[string]*acc{}
	var got, total float64
	for _, q := range Questions() {
		ans, ok := a.Answers[q.ID]
		if !ok || ans.Value == "" {
			ans.Value = Unknown
		}
		res := Result{Question: q, Answer: ans.Value, Evidence: strings.TrimSpace(ans.Evidence), Comment: ans.Comment}
		res.Verified = res.Evidence != ""
		if dom[q.Domain] == nil {
			dom[q.Domain] = &acc{}
		}
		d := dom[q.Domain]
		w := weight(q.Level)
		switch ans.Value {
		case NA:
		case Unknown:
			r.Unanswered++
			d.total += w
			total += w
			res.Gap = true
		default:
			v := map[string]float64{Yes: 1, Partial: 0.5, No: 0}[ans.Value]
			d.got += v * w
			d.total += w
			got += v * w
			total += w
			res.Gap = ans.Value != Yes
			if ans.Value != No && !res.Verified {
				r.Declared++
			}
		}
		if res.Gap {
			d.gaps++
		}
		r.Results = append(r.Results, res)
	}
	for name, d := range dom {
		s := 0
		if d.total > 0 {
			s = int(100 * d.got / d.total)
		}
		r.Domains = append(r.Domains, DomainScore{Domain: name, Score: s, Gaps: d.gaps})
	}
	sort.Slice(r.Domains, func(i, j int) bool { return r.Domains[i].Domain < r.Domains[j].Domain })
	if total > 0 {
		r.Score = int(100 * got / total)
	}
	r.Limits = []string{
		"the review rests on interviews and the documents shown: a practice declared without evidence is marked as declared",
		"an unanswered question counts as a gap, never as in place",
		"the questionnaire covers the main ISO/IEC 27001 and ANSSI themes; it does not replace a certification audit",
	}
	return r, nil
}

func (l Level) severity() finding.Severity {
	switch l {
	case Critical, High:
		return finding.High
	case Medium:
		return finding.Medium
	}
	return finding.Low
}

// Findings turns the gaps into common findings. A "partial" answer lowers
// the severity one step; an unanswered question gives a theoretical finding.
func Findings(r Report) ([]finding.Finding, error) {
	at := r.Date
	if t, err := time.Parse("2006-01-02", at); err == nil {
		at = t.UTC().Format(time.RFC3339)
	}
	if _, err := time.Parse(time.RFC3339, at); err != nil {
		at = time.Now().UTC().Format(time.RFC3339)
	}
	var out []finding.Finding
	for i, x := range r.Results {
		if !x.Gap {
			continue
		}
		sev, conf := x.Level.severity(), finding.Confirmed
		switch x.Answer {
		case Partial:
			sev = map[finding.Severity]finding.Severity{finding.High: finding.Medium, finding.Medium: finding.Low, finding.Low: finding.Low}[sev]
			if !x.Verified {
				conf = finding.Probable
			}
		case Unknown:
			conf = finding.Theoretical
		}
		ex, _ := json.Marshal(x)
		f, err := finding.New(finding.Draft{
			Engine: Engine, Technique: Technique, Target: "org:" + Slug(r.Organisation), Rule: x.ID,
			Title: title(x.Title), Severity: sev, Confidence: conf,
			EvidenceOf: finding.Evidence{Ref: finding.Ref(r.AnswersSHA, fmt.Sprintf("/results/%d", i)), SHA256: finding.Digest(string(ex))},
			ObservedAt: at,
		})
		if err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	finding.Sort(out)
	return out, nil
}

// Slug turns an organisation name into a finding target (ASCII, no space).
func Slug(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '.', r == '-':
			b.WriteRune(r)
		case strings.ContainsRune("àâä", r):
			b.WriteByte('a')
		case strings.ContainsRune("éèêë", r):
			b.WriteByte('e')
		case strings.ContainsRune("îï", r):
			b.WriteByte('i')
		case strings.ContainsRune("ôö", r):
			b.WriteByte('o')
		case strings.ContainsRune("ùûü", r):
			b.WriteByte('u')
		case r == 'ç':
			b.WriteByte('c')
		default:
			if b.Len() > 0 && !strings.HasSuffix(b.String(), "-") {
				b.WriteByte('-')
			}
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" || !(out[0] >= 'a' && out[0] <= 'z' || out[0] >= '0' && out[0] <= '9') {
		out = "o" + out
	}
	if len(out) > 64 {
		out = out[:64]
	}
	return out
}

// title shortens a question to a finding title.
func title(s string) string {
	if len(s) <= finding.MaxTitleBytes {
		return s
	}
	rs := []rune(s)
	for len(string(rs))+4 > finding.MaxTitleBytes {
		rs = rs[:len(rs)-1]
	}
	return strings.TrimSpace(string(rs)) + "…"
}
