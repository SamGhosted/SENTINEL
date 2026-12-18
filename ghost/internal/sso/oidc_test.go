// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package sso

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

// fakeIdP is a lab OpenID provider: discovery, keys, and a token endpoint
// that checks the PKCE verifier and returns a signed ID token.
type fakeIdP struct {
	srv    *httptest.Server
	key    *rsa.PrivateKey
	nonce  string
	claims map[string]any
	forge  bool // sign with another key
}

func newFakeIdP(t *testing.T) *fakeIdP {
	k, _ := rsa.GenerateKey(rand.Reader, 2048)
	f := &fakeIdP{key: k}
	mux := http.NewServeMux()
	f.srv = httptest.NewTLSServer(mux)
	iss := f.srv.URL
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"issuer": iss, "authorization_endpoint": iss + "/authorize", "token_endpoint": iss + "/token",
			"jwks_uri": iss + "/jwks", "id_token_signing_alg_values_supported": []string{"RS256"}})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &k.PublicKey, KeyID: "k1", Algorithm: "RS256", Use: "sig"}}})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		if r.Form.Get("code") != "good-code" || r.Form.Get("code_verifier") == "" {
			http.Error(w, `{"error":"invalid_grant"}`, 400)
			return
		}
		sk := k
		if f.forge {
			sk, _ = rsa.GenerateKey(rand.Reader, 2048)
		}
		sig, _ := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: sk}, (&jose.SignerOptions{}).WithHeader("kid", "k1"))
		c := map[string]any{"iss": iss, "aud": "ghost-console", "sub": "u-123", "exp": time.Now().Add(5 * time.Minute).Unix(), "iat": time.Now().Unix(), "nonce": f.nonce}
		for k, v := range f.claims {
			c[k] = v
		}
		raw, _ := jwt.Signed(sig).Claims(c).Serialize()
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"access_token": "at", "token_type": "Bearer", "id_token": raw, "expires_in": 300})
	})
	t.Cleanup(f.srv.Close)
	return f
}

func TestOIDCLogin(t *testing.T) {
	idp := newFakeIdP(t)
	ctx := context.Background()
	p, err := NewOIDC(ctx, OIDCConfig{Name: "Keycloak labo", Issuer: idp.srv.URL, ClientID: "ghost-console", ClientSecret: "s", RedirectURL: "https://ghost.labo/api/sso/callback",
		Client: idp.srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	st := NewState()
	u, err := p.Begin(&st)
	if err != nil {
		t.Fatal(err)
	}
	q, _ := url.Parse(u)
	if q.Query().Get("code_challenge_method") != "S256" || q.Query().Get("nonce") != st.Nonce || q.Query().Get("state") != st.State {
		t.Fatalf("authorize URL %s", u)
	}
	ms := Mappings{{Group: "ghost-admins", Role: RoleAdmin}, {Group: "ghost-analysts", Role: RoleAnalyst}}
	idp.nonce = st.Nonce
	idp.claims = map[string]any{"preferred_username": "alice", "email": "alice@labo.test", "groups": []string{"ghost-admins"}, "amr": []string{"pwd", "hwk"}}
	id, err := p.Finish(ctx, map[string]string{"state": st.State, "code": "good-code"}, st)
	if err != nil {
		t.Fatal(err)
	}
	if id.Name != "alice" || !id.StrongFactor || id.Subject != "u-123" {
		t.Fatalf("%+v", id)
	}
	if role, err := ms.Authorize(id); err != nil || role != RoleAdmin {
		t.Fatal(role, err)
	}
	// Without a physical key, an administrator is refused.
	idp.claims["amr"] = []string{"pwd", "otp"}
	id, _ = p.Finish(ctx, map[string]string{"state": st.State, "code": "good-code"}, st)
	if _, err := ms.Authorize(id); err != ErrNoStrongFactor {
		t.Fatalf("admin without key: %v", err)
	}
	// Replayed token (other nonce), wrong state, forged signature: refused.
	idp.nonce = "old-nonce"
	if _, err := p.Finish(ctx, map[string]string{"state": st.State, "code": "good-code"}, st); err == nil || !strings.Contains(err.Error(), "nonce") {
		t.Fatalf("replay: %v", err)
	}
	idp.nonce = st.Nonce
	if _, err := p.Finish(ctx, map[string]string{"state": "x", "code": "good-code"}, st); err == nil {
		t.Fatal("wrong state accepted")
	}
	idp.forge = true
	if _, err := p.Finish(ctx, map[string]string{"state": st.State, "code": "good-code"}, st); err == nil {
		t.Fatal("forged token accepted")
	}
	if _, err := NewOIDC(ctx, OIDCConfig{Issuer: "http://insecure", ClientID: "x", RedirectURL: "https://x"}); err == nil {
		t.Fatal("plain http issuer accepted")
	}
}
