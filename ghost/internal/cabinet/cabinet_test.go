// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package cabinet

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/confaudit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
)

func mission(t *testing.T) Mission {
	m, err := ParseMission([]byte(`{"format":"ghost.cabinet.mission.v1","client":"Client <b>X</b>","firm":"Cabinet","auditors":["A"],
	 "start":"2026-11-01","end":"2026-11-05","mandate":"MND-1","scope":["srv"]}`))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func set(t *testing.T, complete bool, raw string) finding.Set {
	r, err := confaudit.Audit([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	fs, err := confaudit.Findings(r)
	if err != nil {
		t.Fatal(err)
	}
	s, err := finding.NewSet(finding.Source{Engine: confaudit.Engine, Technique: confaudit.Technique, Targets: []string{"linux:srv"}, Basis: strings.Repeat("0", 64)},
		finding.Batch{Findings: fs, Complete: complete})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

const before = `{"format":"ghost.confcollect.v1","platform":"linux","host":"srv","collected_at":"2026-10-01T10:00:00Z","data":{"sshd":{"permitrootlogin":"yes"},"firewall":{"active":false}}}`
const after = `{"format":"ghost.confcollect.v1","platform":"linux","host":"srv","collected_at":"2026-11-01T10:00:00Z","data":{"sshd":{"permitrootlogin":"no"},"firewall":{"active":false}}}`

func TestMissionRequired(t *testing.T) {
	for _, s := range []string{`{}`, `{"format":"ghost.cabinet.mission.v1","client":"c","firm":"f","auditors":["a"],"start":"2026-11-01","end":"2026-11-02","scope":["s"]}`,
		`{"format":"ghost.cabinet.mission.v1","client":"c","firm":"f","auditors":["a"],"start":"1/11","end":"2026-11-02","scope":["s"],"mandate":"m"}`} {
		if _, err := ParseMission([]byte(s)); err == nil {
			t.Errorf("accepted %s", s)
		}
	}
}

func TestBuildRetestAndRender(t *testing.T) {
	d, err := Build(Input{Mission: mission(t), Sets: []finding.Set{set(t, true, after)}, Previous: []finding.Set{set(t, true, before)}, Now: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	if d.Retest == nil || len(d.Retest.Corrected) != 1 || d.Retest.Persistent != 1 || d.Retest.New != 0 {
		t.Fatalf("retest %+v", d.Retest)
	}
	md := d.Markdown()
	for _, want := range []string{"Synthèse pour la direction", "Matrice des risques", "Plan d'action", "Contre-audit", "Corrigé", "Limites", "MND-1"} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown lacks %q", want)
		}
	}
	h, err := d.HTML()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(h, "<b>X</b>") || !strings.Contains(h, "&lt;b&gt;X") {
		t.Error("client name not escaped in HTML")
	}
	if strings.Contains(md, "<b>") {
		t.Error("markup kept in Markdown")
	}
}

// A weakness gone from an incomplete run is not called corrected.
func TestIncompleteRunProvesNothing(t *testing.T) {
	d, err := Build(Input{Mission: mission(t), Sets: []finding.Set{set(t, false, after)}, Previous: []finding.Set{set(t, true, before)}, Now: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Retest.Corrected) != 0 || len(d.Retest.Unverified) != 1 {
		t.Fatalf("retest %+v", d.Retest)
	}
}

func TestSeal(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	doc := []byte("# rapport")
	s := SealBytes(doc, priv, time.Now())
	sj := []byte(`{"format":"` + s.Format + `","file_sha256":"` + s.FileSHA + `","key_id":"` + s.KeyID + `","signed_at":"` + s.SignedAt + `","signature":"` + s.Signature + `"}`)
	if _, err := Verify(doc, sj, pub); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify([]byte("# rapport modifié"), sj, pub); err == nil {
		t.Error("modified document accepted")
	}
	if _, err := Verify(doc, sj, other); err == nil {
		t.Error("other key accepted")
	}
}
