// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package console

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/SamGhosted/SENTINEL/ghost/internal/sso"
)

// stubProvider stands for OIDC or SAML (tested with the real libraries in
// internal/sso): it checks the state like they do.
type stubProvider struct{ id sso.Identity }

func (p stubProvider) Name() string { return "labo" }
func (p stubProvider) Begin(st *sso.State) (string, error) {
	return "https://idp.labo/authorize?state=" + url.QueryEscape(st.State), nil
}
func (p stubProvider) Finish(_ context.Context, ans map[string]string, st sso.State) (sso.Identity, error) {
	if ans["state"] != st.State {
		return sso.Identity{}, errors.New("state mismatch")
	}
	return p.id, nil
}

func TestDirectoryLogin(t *testing.T) {
	w, err := OpenWorkspace(t.TempDir(), "Labo")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { w.Close() })
	ms := sso.Mappings{{Group: "ghost-analysts", Role: sso.RoleAnalyst}, {Group: "ghost-admins", Role: sso.RoleAdmin}}
	run := func(id sso.Identity, tamper bool) *httptest.ResponseRecorder {
		h := New(Config{Workspace: w, SSO: SSOConfig{Providers: []sso.Provider{stubProvider{id}}, Mappings: ms}})
		r := httptest.NewRequest("GET", "/api/sso/begin?provider=labo", nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		loc, _ := url.Parse(rec.Header().Get("Location"))
		var cookie *http.Cookie
		for _, c := range rec.Result().Cookies() {
			if c.Name == "ghost_sso" {
				cookie = c
			}
		}
		if cookie == nil || loc == nil {
			t.Fatalf("begin: %d %v", rec.Code, rec.Header())
		}
		state := loc.Query().Get("state")
		if tamper {
			state = "forged"
		}
		cb := httptest.NewRequest("GET", "/api/sso/callback?code=c&state="+url.QueryEscape(state), nil)
		cb.AddCookie(cookie)
		out := httptest.NewRecorder()
		h.ServeHTTP(out, cb)
		// The flow cookie is single use.
		again := httptest.NewRecorder()
		cb2 := httptest.NewRequest("GET", "/api/sso/callback?code=c&state="+url.QueryEscape(state), nil)
		cb2.AddCookie(cookie)
		h.ServeHTTP(again, cb2)
		if again.Header().Get("Location") != "/?sso=expired" || strings.Contains(strings.Join(again.Header().Values("Set-Cookie"), ";"), "ghost_session=") {
			t.Fatalf("flow reused: %d", again.Code)
		}
		return out
	}
	r := run(sso.Identity{Subject: "s1", Name: "Bob", Groups: []string{"ghost-analysts"}}, false)
	if r.Code != http.StatusSeeOther || !strings.Contains(strings.Join(r.Header().Values("Set-Cookie"), ";"), "ghost_session=") {
		t.Fatalf("analyst login: %d %s", r.Code, r.Body)
	}
	if r := run(sso.Identity{Subject: "s2", Name: "Alice", Groups: []string{"ghost-admins"}}, false); r.Header().Get("Location") != "/?sso=strong" {
		t.Fatalf("admin without strong factor: %d", r.Code)
	}
	if r := run(sso.Identity{Subject: "s3", Name: "Eve", Groups: []string{"marketing"}}, false); r.Header().Get("Location") != "/?sso=nogroup" {
		t.Fatalf("unmapped group: %d", r.Code)
	}
	if r := run(sso.Identity{Subject: "s1", Name: "Bob", Groups: []string{"ghost-analysts"}}, true); r.Header().Get("Location") != "/?sso=failed" {
		t.Fatalf("forged state: %d", r.Code)
	}
	if r := run(sso.Identity{Subject: "s4", Name: "Alice", Groups: []string{"ghost-admins"}, StrongFactor: true}, false); r.Code != http.StatusSeeOther {
		t.Fatalf("admin with key: %d %s", r.Code, r.Body)
	}
}
