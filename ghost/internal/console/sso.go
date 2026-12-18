// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package console

import (
	"context"
	"encoding/xml"
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/sso"
)

// Directory login (E18): OpenID Connect and SAML 2.0 through audited
// libraries (internal/sso); the directory groups give the role, an
// administrator needs a phishing-resistant factor attested by the
// provider. Every login is journaled before the session opens.

// SSOConfig is the console's directory login.
type SSOConfig struct {
	Providers []sso.Provider
	Mappings  sso.Mappings
}

type ssoFlows struct {
	mu sync.Mutex
	m  map[string]ssoFlow // cookie value -> flow
}

type ssoFlow struct {
	provider string
	st       sso.State
	at       time.Time
}

func (s *Server) provider(name string) sso.Provider {
	for _, p := range s.cfg.SSO.Providers {
		if p.Name() == name {
			return p
		}
	}
	return nil
}

func (s *Server) ssoRoutes() {
	s.mux.HandleFunc("GET /api/sso", s.ssoList)
	s.mux.HandleFunc("GET /api/sso/begin", s.ssoBegin)
	s.mux.HandleFunc("GET /api/sso/callback", s.ssoCallback)
	s.mux.HandleFunc("POST /api/sso/saml/acs", s.ssoCallback)
	s.mux.HandleFunc("GET /api/sso/saml/metadata", s.ssoMetadata)
}

func (s *Server) ssoList(w http.ResponseWriter, _ *http.Request) {
	var names []string
	for _, p := range s.cfg.SSO.Providers {
		names = append(names, p.Name())
	}
	writeJSON(w, http.StatusOK, map[string]any{"providers": names})
}

func (s *Server) ssoBegin(w http.ResponseWriter, r *http.Request) {
	p := s.provider(r.URL.Query().Get("provider"))
	if p == nil {
		fail(w, http.StatusNotFound, "fournisseur d'identité inconnu")
		return
	}
	st := sso.NewState()
	u, err := p.Begin(&st)
	if err != nil {
		fail(w, http.StatusBadGateway, err.Error())
		return
	}
	id := token()
	s.flows.mu.Lock()
	if s.flows.m == nil {
		s.flows.m = map[string]ssoFlow{}
	}
	for k, f := range s.flows.m {
		if s.cfg.Now().Sub(f.at) > 10*time.Minute {
			delete(s.flows.m, k)
		}
	}
	s.flows.m[id] = ssoFlow{provider: p.Name(), st: st, at: s.cfg.Now()}
	s.flows.mu.Unlock()
	// SameSite=None: the provider's answer comes back from another site
	// (a top-level GET for OIDC, a POST for SAML); the cookie is HttpOnly,
	// Secure, limited to /api/sso/, used once and valid 10 minutes.
	http.SetCookie(w, &http.Cookie{Name: "ghost_sso", Value: id, Path: "/api/sso/", HttpOnly: true, Secure: s.cfg.Secure, SameSite: http.SameSiteNoneMode, MaxAge: 600}) // #nosec G124 -- Secure follows the console's TLS setting (always on behind TLS); HttpOnly and SameSite are set
	http.Redirect(w, r, u, http.StatusFound)
}

func (s *Server) ssoCallback(w http.ResponseWriter, r *http.Request) {
	c, err := r.Cookie("ghost_sso")
	if err != nil {
		ssoRefuse(w, r, "absent")
		return
	}
	s.flows.mu.Lock()
	f, ok := s.flows.m[c.Value]
	delete(s.flows.m, c.Value) // one use
	s.flows.mu.Unlock()
	if !ok || s.cfg.Now().Sub(f.at) > 10*time.Minute {
		ssoRefuse(w, r, "expired")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: "ghost_sso", Value: "", Path: "/api/sso/", MaxAge: -1, HttpOnly: true, Secure: s.cfg.Secure}) // #nosec G124 -- Secure follows the console's TLS setting (always on behind TLS); HttpOnly and SameSite are set
	p := s.provider(f.provider)
	if err := r.ParseForm(); err != nil {
		ssoRefuse(w, r, "unreadable")
		return
	}
	ans := map[string]string{}
	for k := range r.Form {
		ans[k] = r.Form.Get(k)
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	id, err := p.Finish(ctx, ans, f.st)
	if err != nil {
		_ = s.w.Journal("sso:"+f.provider, "login.sso.failed", map[string]string{"reason": err.Error()})
		ssoRefuse(w, r, "failed")
		return
	}
	role, err := s.cfg.SSO.Mappings.Authorize(id)
	if err != nil {
		_ = s.w.Journal(id.Name, "login.sso.refused", map[string]string{"provider": f.provider, "subject": id.Subject, "reason": err.Error()})
		reason := "nogroup"
		if errors.Is(err, sso.ErrNoStrongFactor) {
			reason = "strong"
		}
		ssoRefuse(w, r, reason)
		return
	}
	name := strings.ToLower(id.Name)
	if name == "" {
		name = id.Subject
	}
	u := User{Name: name, Role: role}
	ip := remoteIP(r, s.cfg.BehindApicu)
	s.cfg.Watch.Login(u.Name, ip, "principale", true) // E7: same watch as every other way in
	if err := s.w.Journal(u.Name, "login.sso", map[string]string{"provider": f.provider, "subject": id.Subject, "role": role, "ip": ip,
		"strong_factor": map[bool]string{true: "oui", false: "non"}[id.StrongFactor]}); err != nil {
		ssoRefuse(w, r, "journal")
		return
	}
	sid, _ := s.sessions.New(u, s.cfg.Now())
	http.SetCookie(w, &http.Cookie{Name: "ghost_session", Value: sid, Path: "/", HttpOnly: true, Secure: s.cfg.Secure, SameSite: http.SameSiteStrictMode, MaxAge: 8 * 3600}) // #nosec G124 -- Secure follows the console's TLS setting (always on behind TLS); HttpOnly and SameSite are set
	// Back to the console; the page reads its CSRF token from /api/me.
	// (SameSite=Strict: the cookie is sent from the next same-site navigation.)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// ssoRefuse brings the browser back to the login page with the reason of
// the refusal (a short code the page explains in the user's language): the
// directory sent a person here, a raw error would leave them stranded. The
// detail stays in the journal.
func ssoRefuse(w http.ResponseWriter, r *http.Request, reason string) {
	http.Redirect(w, r, "/?sso="+reason, http.StatusSeeOther)
}

func (s *Server) ssoMetadata(w http.ResponseWriter, _ *http.Request) {
	for _, p := range s.cfg.SSO.Providers {
		if sp, ok := p.(*sso.SAML); ok {
			b, err := xml.MarshalIndent(sp.Metadata(), "", "  ")
			if err != nil {
				fail(w, http.StatusInternalServerError, err.Error())
				return
			}
			w.Header().Set("Content-Type", "application/samlmetadata+xml")
			_, _ = w.Write(b)
			return
		}
	}
	fail(w, http.StatusNotFound, "aucun fournisseur SAML")
}
