// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package orgaudit

import (
	"encoding/json"
	"strings"
	"testing"
)

func answers(t *testing.T, m map[string]Answer) []byte {
	a := Template("Société Exemple SARL")
	a.Date = "2026-11-20"
	for k, v := range m {
		a.Answers[k] = v
	}
	b, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestQuestionnaireComplete(t *testing.T) {
	seen := map[string]bool{}
	for _, q := range Questions() {
		if seen[q.ID] || q.Title == "" || q.Text == "" || q.Risk == "" || q.Remediation == "" || len(q.Refs) == 0 || weight(q.Level) == 0 {
			t.Errorf("%s incomplete or duplicate", q.ID)
		}
		seen[q.ID] = true
	}
	if len(seen) < 30 {
		t.Errorf("only %d questions", len(seen))
	}
}

func TestTemplateIsAllGaps(t *testing.T) {
	r, err := Evaluate(answers(t, nil))
	if err != nil {
		t.Fatal(err)
	}
	if r.Score != 0 || r.Unanswered != len(questions) {
		t.Errorf("score %d unanswered %d", r.Score, r.Unanswered)
	}
	fs, err := Findings(r)
	if err != nil || len(fs) != len(questions) {
		t.Fatalf("%d findings, %v", len(fs), err)
	}
	for _, f := range fs {
		if f.Confidence != "theoretical" || !strings.HasPrefix(f.Target, "org:societe-exemple-sarl") {
			t.Errorf("%+v", f)
		}
	}
}

func TestScoresAndFindings(t *testing.T) {
	all := map[string]Answer{}
	for _, q := range questions {
		all[q.ID] = Answer{Value: Yes, Evidence: "doc"}
	}
	all["ORG-IAM-MFA"] = Answer{Value: No}
	all["ORG-DATA-BACKUP"] = Answer{Value: Partial}
	all["ORG-DEV-SECURE"] = Answer{Value: NA}
	r, err := Evaluate(answers(t, all))
	if err != nil {
		t.Fatal(err)
	}
	if r.Score <= 50 || r.Score >= 100 || r.Declared != 1 {
		t.Errorf("score %d declared %d", r.Score, r.Declared)
	}
	fs, _ := Findings(r)
	if len(fs) != 2 {
		t.Fatalf("%d findings", len(fs))
	}
	for _, f := range fs {
		switch f.Rule {
		case "ORG-IAM-MFA":
			if f.Severity != "high" || f.Confidence != "confirmed" {
				t.Errorf("%+v", f)
			}
		case "ORG-DATA-BACKUP":
			if f.Severity != "medium" || f.Confidence != "probable" {
				t.Errorf("%+v", f)
			}
		}
	}
}

func TestRejects(t *testing.T) {
	for _, s := range []string{``, `{}`, `{"format":"ghost.orgaudit.answers.v1","organisation":"x","answers":{"NOPE":{"value":"yes"}}}`,
		`{"format":"ghost.orgaudit.answers.v1","organisation":"x","answers":{"ORG-IAM-MFA":{"value":"maybe"}}}`,
		`{"format":"ghost.orgaudit.answers.v1","organisation":"","answers":{}}`,
		`{"format":"ghost.orgaudit.answers.v1","organisation":"x","answers":{},"extra":1}`} {
		if _, err := Evaluate([]byte(s)); err == nil {
			t.Errorf("accepted %s", s)
		}
	}
}
