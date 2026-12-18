// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package alert_test

import (
	"bytes"
	"strings"
	"testing"

	"github.com/SamGhosted/SENTINEL/sentinel/backend/internal/alert"
	"github.com/SamGhosted/SENTINEL/sentinel/backend/internal/signer"
	"github.com/SamGhosted/SENTINEL/sentinel/backend/internal/testutil"
)

const now = 1_800_000_000

const capDoc = `<?xml version="1.0" encoding="UTF-8"?>
<alert xmlns="urn:oasis:names:tc:emergency:cap:1.2">
  <identifier>FR-VIGICRUES-0001</identifier>
  <sender>vigicrues@example.invalid</sender>
  <sent>2027-01-15T08:00:00+00:00</sent>
  <status>Actual</status>
  <msgType>Alert</msgType>
  <scope>Public</scope>
  <info>
    <language>fr-FR</language>
    <category>Met</category>
    <event>Crue</event>
    <urgency>Immediate</urgency>
    <severity>Severe</severity>
    <certainty>Observed</certainty>
    <expires>2027-01-15T20:00:00+00:00</expires>
    <headline>Crue de la Seine</headline>
    <description>Montée rapide des eaux.</description>
    <instruction>Rejoignez les étages.</instruction>
    <area>
      <areaDesc>Paris</areaDesc>
      <polygon>48.80,2.25 48.80,2.42 48.90,2.42 48.90,2.25 48.80,2.25</polygon>
      <circle>48.8566,2.3522 10</circle>
      <geocode><valueName>ISO3166-2</valueName><value>FR-75</value></geocode>
    </area>
  </info>
</alert>`

func TestFromCAP(t *testing.T) {
	a, err := alert.FromCAP([]byte(capDoc), "FR", "fr")
	if err != nil {
		t.Fatal(err)
	}
	if a.Identifier != "FR-VIGICRUES-0001" || a.Expires-a.Sent != 12*3600 || len(a.Areas[0].Polygons[0]) != 5 {
		t.Fatalf("unexpected %+v", a)
	}
	if a.Areas[0].Geocodes[0] != "FR-75" || a.Source.AuthoritySignatureVerified {
		t.Fatal("geocode / source")
	}
}

func TestCAPRejections(t *testing.T) {
	bad := []string{
		strings.Replace(capDoc, "<expires>2027-01-15T20:00:00+00:00</expires>", "", 1),
		strings.Replace(capDoc, "<?xml version=\"1.0\" encoding=\"UTF-8\"?>", "<!DOCTYPE x [<!ENTITY a \"b\">]>", 1),
		strings.Replace(capDoc, "2027-01-15T20:00:00", "2027-02-15T20:00:00", 1), // > 7 days
		strings.Replace(capDoc, "48.80,2.25 48.80,2.42", "148.80,2.25 48.80,2.42", 1),
		strings.Repeat("x", alert.MaxCAPSize+1),
	}
	for i, d := range bad {
		if _, err := alert.FromCAP([]byte(d), "FR", "fr"); err == nil {
			t.Errorf("case %d accepted", i)
		}
	}
}

func TestEnvelopeAndJurisdiction(t *testing.T) {
	key, cert := testutil.Cert("FR", []alert.BBox{testutil.France}, now-3600, now+86400)
	a, err := alert.FromCAP([]byte(capDoc), "FR", "fr")
	if err != nil {
		t.Fatal(err)
	}
	a.Sent, a.Expires = now, now+3600
	env, err := alert.Envelope(cert, signer.Local{Key: key}, a, now, true)
	if err != nil {
		t.Fatal(err)
	}
	if !alert.VerifyEnvelopeSignature(env) {
		t.Fatal("self-check failed")
	}
	if bytes.Contains(env, []byte("null")) {
		t.Fatal("null in payload: Rust would refuse it")
	}
	tampered := append([]byte(nil), env...)
	tampered[len(tampered)-100] ^= 1
	if alert.VerifyEnvelopeSignature(tampered) {
		t.Fatal("tampered envelope verified")
	}
	// Out of zone (Tokyo), wrong country, wrong category, wrong key: refused.
	cases := []func(*alert.Alert){
		func(x *alert.Alert) { x.Areas[0].Circles[0].Center = alert.Point{Lat: 35.68, Lon: 139.69} },
		func(x *alert.Alert) { x.Country = "JP" },
		func(x *alert.Alert) { x.Category = "Security" },
		func(x *alert.Alert) { x.Areas[0].Geocodes = []string{"JP-13"} },
	}
	for i, mutate := range cases {
		b, _ := alert.FromCAP([]byte(capDoc), "FR", "fr")
		b.Sent, b.Expires = now, now+3600
		mutate(b)
		if _, err := alert.Envelope(cert, signer.Local{Key: key}, b, now, true); err == nil {
			t.Errorf("case %d signed", i)
		}
	}
	otherKey, _ := testutil.Cert("FR", []alert.BBox{testutil.France}, now-3600, now+86400)
	if _, err := alert.Envelope(cert, signer.Local{Key: otherKey}, a, now, true); err == nil {
		t.Fatal("signed with a key that is not the certified one")
	}
	if _, err := alert.Envelope(cert, signer.Local{Key: key}, a, now+2*86400, true); err == nil {
		t.Fatal("signed with an expired certificate")
	}
}
