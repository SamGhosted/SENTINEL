// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package nis2

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

var aware = time.Date(2026, 11, 20, 8, 0, 0, 0, time.UTC)

func b(v bool) *bool { return &v }

func states(ds []Deadline) map[string]string {
	m := map[string]string{}
	for _, d := range ds {
		m[d.Kind] = d.State
	}
	return m
}

func TestUnknownSignificanceRunsDeadlines(t *testing.T) {
	in := Incident{ID: "I1", AwareAt: aware}
	s := states(Deadlines(in, aware.Add(30*time.Hour)))
	if s[EarlyWarning] != "late" || s[Notification] != "due" || s[Final] != "waiting" || s[GDPR] != "due" {
		t.Fatal(s)
	}
}

func TestNotSignificantNoPersonalData(t *testing.T) {
	in := Incident{ID: "I1", AwareAt: aware, SevereDisruption: b(false), FinancialLoss: b(false), HarmToOthers: b(false), PersonalData: b(false)}
	if ds := Deadlines(in, aware); len(ds) != 0 {
		t.Fatal(ds)
	}
}

func TestFinalRunsFromNotification(t *testing.T) {
	sent := aware.Add(70 * time.Hour)
	in := Incident{ID: "I1", AwareAt: aware, SevereDisruption: b(true), PersonalData: b(false),
		Sent: map[string]time.Time{EarlyWarning: aware.Add(20 * time.Hour), Notification: sent}}
	for _, d := range Deadlines(in, sent.Add(time.Hour)) {
		if d.Kind == Final && (!d.Due.Equal(sent.AddDate(0, 1, 0)) || d.State != "due") {
			t.Fatal(d)
		}
		if d.Kind == EarlyWarning && d.State != "done" {
			t.Fatal(d)
		}
	}
}

func TestDraftMarksMissing(t *testing.T) {
	r := New("Exemple SARL", "ANSSI (CERT-FR)", "CNIL")
	in := Incident{ID: "I1", AwareAt: aware, Description: "Chiffrement de serveurs de fichiers", Malicious: b(true)}
	s, n, err := Draft(r, in, EarlyWarning, aware.Add(time.Hour))
	if err != nil || n != 3 || !strings.Contains(s, "ANSSI") || !strings.Contains(s, "malveillants ? oui") {
		t.Fatalf("%d %v\n%s", n, err, s)
	}
	for _, k := range []string{Notification, Final, GDPR} {
		if _, _, err := Draft(r, in, k, aware); err != nil {
			t.Fatal(k, err)
		}
	}
	if _, _, err := Draft(r, in, "other", aware); err == nil {
		t.Fatal("unknown kind accepted")
	}
}

func TestParse(t *testing.T) {
	r := New("E", "A", "C")
	r.Incidents = append(r.Incidents, Incident{ID: "I1", AwareAt: aware}, Incident{ID: "I1", AwareAt: aware})
	raw, _ := json.Marshal(r)
	if _, err := Parse(raw); err == nil {
		t.Fatal("duplicate id accepted")
	}
}
