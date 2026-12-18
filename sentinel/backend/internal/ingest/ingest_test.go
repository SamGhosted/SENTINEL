// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package ingest_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/sentinel/backend/internal/alert"
	"github.com/SamGhosted/SENTINEL/sentinel/backend/internal/ingest"
	"github.com/SamGhosted/SENTINEL/sentinel/backend/internal/signer"
	"github.com/SamGhosted/SENTINEL/sentinel/backend/internal/store"
	"github.com/SamGhosted/SENTINEL/sentinel/backend/internal/testutil"
)

const doc = `<alert xmlns="urn:oasis:names:tc:emergency:cap:1.2"><identifier>ID-1</identifier><sender>s@example.invalid</sender>
<sent>2027-01-15T08:00:00Z</sent><status>Actual</status><msgType>Alert</msgType><scope>Public</scope>
<info><language>fr</language><category>Met</category><event>Orage</event><urgency>Expected</urgency><severity>Moderate</severity>
<certainty>Likely</certainty><expires>2027-01-15T18:00:00Z</expires><headline>Orages</headline>
<area><areaDesc>Lyon</areaDesc><circle>45.76,4.83 20</circle></area></info></alert>`

func TestPollSignStore(t *testing.T) {
	sent := time.Date(2027, 1, 15, 8, 0, 0, 0, time.UTC)
	key, cert := testutil.Cert("FR", []alert.BBox{testutil.France}, uint64(sent.Unix())-3600, uint64(sent.Unix())+86400)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(doc))
	}))
	defer srv.Close()
	st := store.NewMemory()
	in := &ingest.Ingestor{Store: st, Cert: cert, Signer: signer.Local{Key: key}, Client: srv.Client(), Now: func() time.Time { return sent.Add(time.Minute) }}
	f := ingest.Feed{Country: "FR", Lang: "fr", URL: srv.URL}
	r, err := in.Poll(context.Background(), f)
	if err != nil || r.Stored != 1 {
		t.Fatalf("%+v %v", r, err)
	}
	r, _ = in.Poll(context.Background(), f)
	if r.Duplicate != 1 {
		t.Fatalf("idempotence %+v", r)
	}
	l, _ := st.ActiveAlerts(context.Background(), "FR", sent)
	if len(l) != 1 || !alert.VerifyEnvelopeSignature(l[0].Envelope) {
		t.Fatal("stored envelope")
	}
	// A feed for another country is refused by the jurisdiction check.
	if _, err := in.IngestDocument(context.Background(), ingest.Feed{Country: "JP", Lang: "fr"}, []byte(strings.Replace(doc, "ID-1", "ID-2", 1))); err == nil {
		t.Fatal("JP alert signed with a FR key")
	}
}

type fakeAuthority bool

func (f fakeAuthority) VerifyCAP(_ ingest.Feed, doc []byte) ([]byte, bool) { return doc, bool(f) }

func TestAuthorityFlag(t *testing.T) {
	sent := time.Date(2027, 1, 15, 8, 0, 0, 0, time.UTC)
	key, cert := testutil.Cert("FR", []alert.BBox{testutil.France}, uint64(sent.Unix())-3600, uint64(sent.Unix())+86400)
	for _, tc := range []struct {
		auth ingest.AuthorityVerifier
		want bool
	}{{nil, false}, {fakeAuthority(false), false}, {fakeAuthority(true), true}} {
		st := store.NewMemory()
		in := &ingest.Ingestor{Store: st, Cert: cert, Signer: signer.Local{Key: key}, Now: func() time.Time { return sent }, Authority: tc.auth}
		if _, err := in.IngestDocument(context.Background(), ingest.Feed{Country: "FR", Lang: "fr"}, []byte(doc)); err != nil {
			t.Fatal(err)
		}
		l, _ := st.ActiveAlerts(context.Background(), "FR", sent)
		if got := strings.Contains(string(l[0].Envelope), `"authority_signature_verified":true`); got != tc.want {
			t.Fatalf("auth %v: flag %v", tc.auth, got)
		}
	}
}
