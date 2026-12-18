// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package cases

import (
	"os"
	"strings"
	"testing"
	"time"
)

// E16: a guide followed step by step, host evidence under custody, the
// incident report and the authority drafts.
func TestIncidentResponse(t *testing.T) {
	r := newRig(t)
	c, err := r.b.OpenCase(ctx, "acme", "Rançongiciel sur le serveur de fichiers", "high", "ana")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.b.MarkStep(ctx, c.ID, "isolate", "done", "", "ana"); err == nil {
		t.Fatal("step without a guide")
	}
	if _, err := r.b.StartPlaybook(ctx, c.ID, "unknown", "ana"); err == nil {
		t.Fatal("unknown guide")
	}
	if _, err := r.b.StartPlaybook(ctx, c.ID, "ransomware", "ana"); err != nil {
		t.Fatal(err)
	}
	r.clk.add(10 * time.Minute)
	if _, err := r.b.MarkStep(ctx, c.ID, "isolate", "done", "srv-files isolé", "ana"); err != nil {
		t.Fatal(err)
	}
	if _, err := r.b.MarkStep(ctx, c.ID, "no-pay", "skipped", "", "ana"); err == nil {
		t.Fatal("skipped without a reason")
	}
	if _, err := r.b.MarkStep(ctx, c.ID, "nope", "done", "", "ana"); err == nil {
		t.Fatal("unknown step")
	}
	r.clk.add(2 * time.Hour)
	if _, err := r.b.MarkStep(ctx, c.ID, "declare-24h", "done", "alerte précoce envoyée au CERT-FR", "ana"); err != nil {
		t.Fatal(err)
	}
	// Host evidence: written once under its digest, custody journaled.
	procs := []byte("PID USER CMD\n1 root /sbin/init\n4242 www /tmp/.x/locker\n")
	a, err := r.b.AddEvidence(ctx, c.ID, "processus", procs, "srv-files", "collect-incident-linux.sh 1.0", "ana")
	if err != nil || a.Source != "host" || a.Origin != "srv-files" {
		t.Fatalf("%+v %v", a, err)
	}
	if !strings.Contains(r.l.all(), "blue.case.evidence.collected ana") || !strings.Contains(r.l.all(), a.Digest) || strings.Contains(r.l.all(), "locker") {
		t.Fatalf("custody not journaled, or content in the ledger: %s", r.l.all())
	}
	if got, err := r.b.EvidenceContent(c.ID, a.ID); err != nil || string(got) != string(procs) {
		t.Fatalf("%q %v", got, err)
	}
	if _, err := r.b.AddEvidence(ctx, c.ID, "", procs, "x", "y", "ana"); err == nil {
		t.Fatal("element without a name")
	}
	// The book is rebuilt identically; the timeline skips the raw element.
	_ = r.b.Close()
	r.open()
	c2, _ := r.b.Get(c.ID)
	if c2.Playbook == nil || c2.Playbook.Steps["isolate"].State != "done" || len(c2.Artifacts) != 1 {
		t.Fatalf("%+v", c2.Playbook)
	}
	tl, err := r.b.Timeline(c.ID, Sources{})
	if err != nil || !strings.Contains(tlText(tl), "evidence "+a.ID) || !strings.Contains(tlText(tl), "step isolate done") {
		t.Fatalf("%v %v", tlText(tl), err)
	}
	inc := IncidentOf(c2, []Proposal{{Response: "r-1", Action: "host_isolate", Target: "srv-files", Status: "proposed"}}, r.clk.Now())
	if inc.Progress != "2/13 étapes" {
		t.Fatalf("%s", inc.Progress)
	}
	ew := ""
	for _, d := range inc.Deadlines {
		if d.Kind == "early-warning" {
			ew = d.State
		}
	}
	if ew != "done" {
		t.Fatalf("the ticked step does not close the early warning: %+v", inc.Deadlines)
	}
	rep := Report(inc, tl, "Acme", r.clk.Now())
	for _, want := range []string{"# Rapport d'incident", "[x] **contenir**", a.Digest, "host_isolate sur srv-files", "Notification d'incident (72 h)"} {
		if !strings.Contains(rep, want) {
			t.Fatalf("report lacks %q:\n%s", want, rep)
		}
	}
	drafts := Drafts(inc, "Acme", r.clk.Now())
	if _, ok := drafts["early-warning"]; ok {
		t.Fatal("draft for a declaration already sent")
	}
	if !strings.Contains(drafts["notification"], "ANSSI") || !strings.Contains(drafts["gdpr"], "CNIL") {
		t.Fatalf("%v", keys(drafts))
	}
	// Tampering with the stored element is detected.
	_ = os.WriteFile(r.b.artifactPath(a.Digest), []byte("altered"), 0o600)
	if _, err := r.b.EvidenceContent(c.ID, a.ID); err == nil {
		t.Fatal("tampered element read")
	}
}

func tlText(t Timeline) string {
	var s []string
	for _, it := range t.Items {
		s = append(s, it.Summary)
	}
	return strings.Join(s, "\n")
}

func keys(m map[string]string) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}
