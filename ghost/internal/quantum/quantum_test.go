// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package quantum

import (
	"strings"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/cbom"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/sshaudit"
)

var now = time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)

func TestReadinessHarvestAndMosca(t *testing.T) {
	eps := []cbom.Endpoint{
		{Source: cbom.SourceActive, Target: "web.client.test", Reachable: true, PQHybrid: true, DefaultGroup: "X25519MLKEM768",
			Protocols: []cbom.ProtocolResult{{Version: "TLS 1.3", Accepted: true}},
			Chain:     []cbom.Certificate{{Role: "leaf", PublicKeyAlgorithm: "ECDSA", KeyBits: 256, SignatureAlgorithm: "ECDSA-SHA256", NotAfter: "2027-06-01T00:00:00Z"}}},
		{Source: cbom.SourceActive, Target: "legacy.client.test", Reachable: true, DefaultGroup: "X25519",
			Protocols: []cbom.ProtocolResult{{Version: "TLS 1.2", Accepted: true}, {Version: "TLS 1.0", Accepted: true}},
			Chain:     []cbom.Certificate{{Role: "leaf", PublicKeyAlgorithm: "RSA", KeyBits: 1024, SignatureAlgorithm: "SHA1-RSA"}}},
	}
	ssh := []sshaudit.Host{{Address: "bastion.client.test", Services: []sshaudit.Service{{Port: 22, KexInitRead: true, KexAlgorithms: []string{"mlkem768x25519-sha256"}}}}}
	obs := append(FromCBOM(eps), FromSSH(ssh)...)
	a := Assess(Config{Org: "o", Now: now, Data: map[string]Data{"legacy.client.test": {LifetimeYears: 10, Sensitive: true}}}, obs)
	got := map[string]AssetScore{}
	for _, s := range a.Assets {
		got[s.Asset] = s
	}
	web, leg, bas := got["web.client.test"], got["legacy.client.test"], got["bastion.client.test"]
	if !(bas.Score > web.Score && web.Score > leg.Score) {
		t.Fatalf("order: bastion %d web %d legacy %d", bas.Score, web.Score, leg.Score)
	}
	if web.Harvest || !leg.Harvest || !leg.Late || leg.Priority != "P1" {
		t.Fatalf("%+v %+v", web, leg)
	}
	if leg.MigrateBy["échéance réglementaire"] != 2035-10-3 {
		t.Fatal(leg.MigrateBy)
	}
	total := 0
	for _, f := range leg.Factors {
		total += f.Points
	}
	if total != leg.Score || a.HarvestExposed != 1 || a.Late != 1 {
		t.Fatal(total, leg.Score, a)
	}
	// A return to classical on the web server is a regression.
	eps[0].PQHybrid, eps[0].DefaultGroup = false, "X25519"
	b := Assess(Config{Org: "o", Now: now}, append(FromCBOM(eps), FromSSH(ssh)...))
	rs := Regressions(a, b)
	if len(rs) != 1 || rs[0].Asset != "web.client.test" {
		t.Fatal(rs)
	}
}

func TestRegressionBlueRecord(t *testing.T) {
	recs := BlueRecords([]Regression{{Asset: "web.client.test", Detail: "retour à un échange de clés classique"}}, now)
	ev, err := monitor.Decode(recs[0], now, monitor.Limits{}.WithDefaults())
	if err != nil || ev.Action != "crypto.pq.regression" {
		t.Fatal(ev, err)
	}
}

func TestMigrationPlan(t *testing.T) {
	a := Assessment{Org: "o", MigrationYears: 3, Assets: []AssetScore{
		{Asset: "b", Priority: "P3", MigrateBy: map[string]int{"échéance réglementaire": 2030}, Actions: []string{"Préparer des certificats ML-DSA", "Activer l'échange de clés hybride"}},
		{Asset: "a", Priority: "P1", MigrateBy: map[string]int{"échéance réglementaire": 2025}, Actions: []string{"Activer l'échange de clés hybride", "Corriger d'abord les faiblesses classiques"}},
		{Asset: "c", Priority: "P4"},
	}}
	p := MigrationPlan(a)
	if len(p.Waves) != 2 || p.Waves[0].Assets[0].Asset != "a" || p.Waves[1].Assets[0].Asset != "b" {
		t.Fatalf("%+v", p.Waves)
	}
	if !strings.Contains(p.Waves[0].Assets[0].Steps[0], "faiblesses classiques") || !strings.Contains(p.Waves[1].Assets[0].Steps[0], "échange de clés") {
		t.Fatalf("order: %v %v", p.Waves[0].Assets[0].Steps, p.Waves[1].Assets[0].Steps)
	}
}
