// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package sso

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/xml"
	"html"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"testing"
	"time"

	"github.com/crewjam/saml"
)

func certFor(t *testing.T, cn string) (*rsa.PrivateKey, *x509.Certificate) {
	t.Helper()
	k, _ := rsa.GenerateKey(rand.Reader, 2048)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return k, c
}

type spLookup struct{ md *saml.EntityDescriptor }

func (s spLookup) GetServiceProvider(*http.Request, string) (*saml.EntityDescriptor, error) {
	return s.md, nil
}

type session struct{ s *saml.Session }

func (s session) GetSession(http.ResponseWriter, *http.Request, *saml.IdpAuthnRequest) *saml.Session {
	return s.s
}

var formValue = regexp.MustCompile(`name="(SAMLResponse|RelayState)" value="([^"]*)"`)

// TestSAMLLogin runs a real SP-initiated exchange against crewjam/saml's
// identity provider: a signed assertion with groups and the authentication
// context.
func TestSAMLLogin(t *testing.T) {
	ik, ic := certFor(t, "idp.labo")
	sk, sc := certFor(t, "ghost.labo")
	idpURL, _ := url.Parse("https://idp.labo/sso")
	mdURL, _ := url.Parse("https://idp.labo/metadata")
	idp := &saml.IdentityProvider{Key: ik, Signer: ik, Certificate: ic, SSOURL: *idpURL, MetadataURL: *mdURL}
	raw, _ := xml.Marshal(idp.Metadata())
	p, err := NewSAML(SAMLConfig{Name: "ADFS labo", EntityID: "https://ghost.labo/api/sso/saml/metadata", ACSURL: "https://ghost.labo/api/sso/saml/acs",
		IDPMetadata: raw, Key: sk, Certificate: sc, GroupsAttr: "eduPersonAffiliation"})
	if err != nil {
		t.Fatal(err)
	}
	sess := &saml.Session{ID: "s1", NameID: "bob@labo.test", UserName: "bob", Groups: []string{"ghost-analysts"}, AuthnContextClassRef: "urn:oasis:names:tc:SAML:2.0:ac:classes:X509",
		CreateTime: time.Now(), ExpireTime: time.Now().Add(time.Hour)}
	idp.ServiceProviderProvider = spLookup{p.Metadata()}
	idp.SessionProvider = session{sess}
	login := func(st State) map[string]string {
		u, err := p.Begin(&st)
		if err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		idp.ServeSSO(w, httptest.NewRequest("GET", u, nil))
		ans := map[string]string{}
		for _, m := range formValue.FindAllStringSubmatch(w.Body.String(), -1) {
			ans[m[1]] = html.UnescapeString(m[2])
		}
		if ans["SAMLResponse"] == "" {
			t.Fatalf("IdP answer: %d %s", w.Code, w.Body)
		}
		ans["_rid"] = st.RequestID
		return ans
	}
	st := NewState()
	ans := login(st)
	st.RequestID = ans["_rid"]
	id, err := p.Finish(context.Background(), ans, st)
	if err != nil {
		t.Fatal(err)
	}
	if id.Subject != "bob@labo.test" || len(id.Groups) != 1 || id.Groups[0] != "ghost-analysts" || !id.StrongFactor {
		t.Fatalf("%+v", id)
	}
	ms := Mappings{{Group: "ghost-analysts", Role: RoleAnalyst}}
	if role, err := ms.Authorize(id); err != nil || role != RoleAnalyst {
		t.Fatal(role, err)
	}
	// The response answers another request: refused (no replay, no
	// unsolicited assertion).
	other := NewState()
	other.RequestID = "id-unrelated"
	ans2 := login(other)
	if _, err := p.Finish(context.Background(), ans2, State{State: other.State, RequestID: "id-unrelated"}); err == nil {
		t.Fatal("response to another request accepted")
	}
	// Tampered response: refused.
	st3 := NewState()
	ans3 := login(st3)
	st3.RequestID = ans3["_rid"]
	b := []byte(ans3["SAMLResponse"])
	b[len(b)/2] ^= 1
	ans3["SAMLResponse"] = string(b)
	if _, err := p.Finish(context.Background(), ans3, st3); err == nil {
		t.Fatal("tampered response accepted")
	}
}
