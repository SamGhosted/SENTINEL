// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package console

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/SamGhosted/SENTINEL/ghost/internal/pqtls"
	"io"
	"io/fs"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/domaincheck"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/notify"
	"github.com/SamGhosted/SENTINEL/ghost/internal/ctl"
	"github.com/SamGhosted/SENTINEL/ghost/internal/i18n"
	"github.com/SamGhosted/SENTINEL/ghost/internal/ransomready"
	"github.com/SamGhosted/SENTINEL/ghost/internal/surface"
)

//go:embed web
var webFS embed.FS

const csp = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; font-src 'self'; " +
	"base-uri 'none'; form-action 'self'; frame-ancestors 'none'"

// Config of the console.
type Config struct {
	Workspace  *Workspace
	Secure     bool   // served over TLS: cookies marked Secure
	CertFile   string // the TLS certificate served (its authority is handed to agents)
	DaemonSock string // ghostd socket for the Blue Team, mandates and engines (optional)
	TSA        string // RFC 3161 time-stamping authority: sealed reports are also time-stamped (optional)
	CTBase     string // Certificate Transparency search service (default crt.sh)
	Now        func() time.Time
	// Assistant runs the console actions (E1).
	Assistant AssistantConfig
	// Watch is GHOST's watch over its own console (E7); may be nil.
	Watch *SelfWatch
	// BehindApicu: the console is served through Apicu on the loopback,
	// which gives the client address in X-Forwarded-For.
	BehindApicu bool
	// Surface replaces the sources of the Internet surface watch (tests).
	Surface *surface.Config
	// Channels receive the alerts the console raises itself (E9).
	Channels map[string]notify.Channel
	// Keys enables physical keys and passkeys (WebAuthn, E18).
	Keys KeysConfig
	// SSO is the directory login (OIDC, SAML, E18).
	SSO SSOConfig
	// Agents configures the enrollment of GHOST agents (A9).
	Agents AgentsConfig
	// Backups are the backup solutions read for the ransomware readiness
	// (E14, ransomready.DriversFromEnv).
	Backups []ransomready.Driver
	// Channels receive the alerts the console raises itself (E9).
}

// Server is the console's HTTP handler.
type Server struct {
	cfg      Config
	w        *Workspace
	sessions Sessions
	jobs     jobs
	keys     *keys
	flows    ssoFlows
	mux      *http.ServeMux
	busy     sync.Mutex // one heavy action at a time (report, domain check)
	surf     surfaceState
	demo     bool // demonstration workspace (A7): fictitious data, no change, no daemon
}

// New builds the console.
func New(cfg Config) *Server {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	demo := cfg.Workspace != nil && IsDemo(cfg.Workspace.Dir)
	if demo {
		cfg.DaemonSock = "" // a demonstration never reaches ghostd
	}
	s := &Server{cfg: cfg, w: cfg.Workspace, mux: http.NewServeMux(), demo: demo}
	if k, err := newKeys(cfg.Workspace, cfg.Keys); err != nil {
		// A bad key configuration refuses the logins that would need a key
		// rather than letting them through without one (fail closed).
		s.keys = &keys{cfg: cfg.Keys, broken: err}
	} else {
		s.keys = k
	}
	s.keyRoutes()
	s.homeRoutes()
	s.userRoutes()
	s.ssoRoutes()
	sub, _ := fs.Sub(webFS, "web")
	s.mux.Handle("GET /", http.FileServerFS(sub))
	s.mux.HandleFunc("POST /api/login", s.login)
	// Apicu agents reach the hub at the console's own address (each request
	// carries the agent's token; the hub checks it).
	s.mux.Handle("GET /v1/apicu/", s.w.Hub())
	s.mux.Handle("POST /v1/apicu/", s.w.Hub())
	// The Apicu agent program is public (its integrity is checked against
	// the fingerprint in the install command an administrator copied).
	s.mux.HandleFunc("GET /download/ghost-apicu", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		http.ServeFile(w, r, agentBinary())
	})
	s.mux.HandleFunc("GET /api/demo", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]bool{"demo": s.demo})
	})
	s.mux.HandleFunc("POST /api/logout", s.logout)
	s.mux.HandleFunc("GET /api/me", s.need(RoleReader, s.me))
	s.mux.HandleFunc("GET /api/overview", s.need(RoleReader, s.overview))
	s.mux.HandleFunc("GET /api/findings", s.need(RoleReader, s.findings))
	s.mux.HandleFunc("GET /api/config", s.need(RoleReader, s.config))
	s.mux.HandleFunc("GET /api/vulns", s.need(RoleReader, s.vulns))
	s.mux.HandleFunc("GET /api/inventory", s.need(RoleReader, s.inventory))
	s.mux.HandleFunc("GET /api/conformity", s.need(RoleReader, s.conformity))
	s.mux.HandleFunc("GET /api/conformity/report", s.need(RoleReader, s.conformityReport))
	s.mux.HandleFunc("GET /api/governance/{doc}", s.need(RoleReader, s.governance))
	s.mux.HandleFunc("GET /api/nis2", s.need(RoleReader, s.nis2Get))
	s.mux.HandleFunc("POST /api/nis2", s.need(RoleAnalyst, s.nis2Post))
	s.mux.HandleFunc("GET /api/apicu", s.need(RoleReader, s.apicuGet))
	s.mux.HandleFunc("GET /api/apicu/events", s.need(RoleReader, s.apicuEvents))
	s.mux.HandleFunc("POST /api/apicu/agent", s.need(RoleAdmin, s.apicuAgent))
	s.mux.HandleFunc("POST /api/apicu/unban", s.need(RoleAnalyst, s.apicuUnban))
	s.mux.HandleFunc("POST /api/apicu/policy", s.need(RoleAdmin, s.apicuPolicy))
	s.mux.HandleFunc("POST /api/apicu/token", s.need(RoleAnalyst, s.apicuToken))
	s.mux.HandleFunc("POST /api/upload", s.need(RoleAnalyst, s.upload))
	s.inviteRoutes()
	s.assistantRoutes()
	s.redRoutes()
	s.agentRoutes()
	s.routesCoverage()
	s.blueResponseRoutes()
	s.incidentRoutes()
	s.gatewayRoutes()
	s.codeRoutes()
	s.mux.HandleFunc("POST /api/hosts/retire", s.need(RoleAdmin, s.hostRetire))
	s.mux.HandleFunc("POST /api/domain", s.need(RoleAnalyst, s.domain))
	s.mux.HandleFunc("POST /api/report", s.need(RoleAnalyst, s.report))
	s.mux.HandleFunc("GET /api/report/latest", s.need(RoleReader, s.reportLatest))
	s.mux.HandleFunc("GET /api/journal", s.need(RoleAdmin, s.journal))
	s.mux.HandleFunc("GET /api/trust", s.need(RoleReader, s.trustGet))
	s.mux.HandleFunc("POST /api/trust/scan", s.need(RoleAnalyst, s.trustScan))
	s.mux.HandleFunc("POST /api/trust/ct", s.need(RoleAnalyst, s.trustCT))
	s.mux.HandleFunc("GET /api/daemon/{op...}", s.need(RoleReader, s.daemon))
	s.mux.HandleFunc("GET /api/oncall", s.need(RoleReader, s.onCallGet))
	s.mux.HandleFunc("POST /api/oncall/ack", s.need(RoleAnalyst, s.onCallAck))
	s.mux.HandleFunc("POST /api/oncall", s.need(RoleAdmin, s.onCallSet))
	s.mux.HandleFunc("GET /api/remediation", s.need(RoleReader, s.remediationGet))
	s.mux.HandleFunc("POST /api/remediation/{id}", s.need(RoleAnalyst, s.remediationPost))
	s.mux.HandleFunc("POST /api/remediation/{id}/retest", s.need(RoleAnalyst, s.remediationRetest))
	s.mux.HandleFunc("GET /api/direction", s.need(RoleReader, s.directionGet))
	s.mux.HandleFunc("GET /api/help", s.need(RoleReader, s.helpGet))
	s.mux.HandleFunc("GET /api/mandate/form", s.need(RoleReader, s.mandateForm))
	s.mux.HandleFunc("POST /api/mandate/depot", s.need(RoleAdmin, s.mandateBoxPut))
	s.mux.HandleFunc("GET /api/mandate/depot", s.need(RoleAnalyst, s.mandateBoxList))
	s.mux.HandleFunc("GET /api/upgrade", s.need(RoleAdmin, s.upgradeStatus))
	s.mux.HandleFunc("POST /api/upgrade", s.need(RoleAdmin, s.upgradeRequest))
	s.mux.HandleFunc("GET /api/tools/ghost-cle/{os}", s.need(RoleReader, s.toolGet))
	s.mux.HandleFunc("GET /api/sources", s.need(RoleReader, func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, s.w.sourceStates(s.cfg.Now()))
	}))
	s.mux.HandleFunc("GET /api/trends", s.need(RoleReader, s.trendsGet))
	s.mux.HandleFunc("POST /api/report/pdf", s.need(RoleAnalyst, s.reportPDF))
	s.mux.HandleFunc("GET /api/report/pdf/{name}", s.need(RoleReader, s.reportPDFGet))
	s.mux.HandleFunc("GET /api/surface", s.need(RoleReader, s.surfaceGet))
	s.mux.HandleFunc("GET /api/ransomware", s.need(RoleReader, s.ransomGet))
	s.mux.HandleFunc("GET /api/ransomware/plan", s.need(RoleReader, s.ransomPlan))
	s.mux.HandleFunc("POST /api/restore-tests", s.need(RoleAnalyst, s.restoreTestPost))
	s.mux.HandleFunc("POST /api/me/lang", s.need(RoleReader, s.setLang))
	s.mux.HandleFunc("GET /api/bases", s.need(RoleReader, s.basesGet))
	s.mux.HandleFunc("POST /api/bases/update", s.need(RoleAnalyst, s.basesUpdate))
	s.mux.HandleFunc("GET /bases", s.basesHTML)
	s.mux.HandleFunc("GET /bases.js", s.basesJS)
	return s
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Content-Security-Policy", csp)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
	if s.cfg.Secure {
		h.Set("Strict-Transport-Security", "max-age=31536000")
	}
	if strings.HasPrefix(r.URL.Path, "/api/") {
		h.Set("Cache-Control", "no-store")
	}
	// E19: the messages follow the browser's language until the session
	// gives the user's own choice.
	lw := &langWriter{ResponseWriter: w, lang: i18n.FromAcceptLanguage(r.Header.Get("Accept-Language"))}
	if s.demo && !demoWriteAllowed(r) {
		fail(lw, http.StatusForbidden, "Démonstration : aucune action n'est exécutée, les données sont fictives")
		return
	}
	s.mux.ServeHTTP(lw, r)
}

// langWriter carries the language of the answer to fail.
type langWriter struct {
	http.ResponseWriter
	lang string
}

// tr translates a French text into the answer's language.
func tr(w http.ResponseWriter, fr string) string {
	if lw, ok := w.(*langWriter); ok {
		return i18n.T(lw.lang, fr)
	}
	return fr
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(emptyLists(v))
}

func fail(w http.ResponseWriter, code int, msg string) {
	cause, next, contact := explainError(msg)
	out := map[string]string{"error": tr(w, cause)}
	if cause != msg {
		out["detail"] = msg // the original, often the daemon's own words
	}
	if next != "" {
		out["next"] = tr(w, next)
	}
	if contact != "" {
		out["contact"] = tr(w, contact)
	}
	writeJSON(w, code, out)
}

type ctxKey struct{}

func sessionOf(r *http.Request) *Session { s, _ := r.Context().Value(ctxKey{}).(*Session); return s }

// need checks the session, the role and, for any change, the CSRF token
// sent in a header (a cross-site page can neither read nor set it).
// SignedIn reports whether the request carries a live session (used by the
// protection in front of the console: a signed-in person is never locked
// out by an address ban; each request is still inspected).
func (s *Server) SignedIn(r *http.Request) bool {
	c, err := r.Cookie("ghost_session")
	if err != nil {
		return false
	}
	_, ok := s.sessions.Get(c.Value, s.cfg.Now())
	return ok
}

func (s *Server) need(role string, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie("ghost_session")
		if err != nil {
			fail(w, http.StatusUnauthorized, "connexion requise")
			return
		}
		ss, ok := s.sessions.Get(c.Value, s.cfg.Now())
		if !ok {
			fail(w, http.StatusUnauthorized, "session expirée")
			return
		}
		if r.Method != http.MethodGet && !sameToken(r.Header.Get("X-Ghost-CSRF"), ss.CSRF) {
			fail(w, http.StatusForbidden, "jeton anti-falsification absent ou invalide")
			return
		}
		if !can(ss.Role, role) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": tr(w, "rôle insuffisant : ") + role + tr(w, " requis")})
			return
		}
		if lw, ok := w.(*langWriter); ok && ss.Lang != "" {
			lw.lang = ss.Lang
		}
		h(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, ss)))
	}
}

func readJSON(r *http.Request, max int64, v any) error {
	dec := json.NewDecoder(io.LimitReader(r.Body, max))
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	var in struct{ User, Password, Code string }
	if err := readJSON(r, 4096, &in); err != nil {
		fail(w, http.StatusBadRequest, "requête invalide")
		return
	}
	ip := remoteIP(r, s.cfg.BehindApicu)
	u, err := s.w.Accounts.Check(strings.ToLower(strings.TrimSpace(in.User)), in.Password, strings.TrimSpace(in.Code), s.cfg.Now())
	if err != nil {
		_ = s.w.Journal(in.User, "login.failed", map[string]string{"ip": ip})
		s.cfg.Watch.Login(in.User, ip, "principale", false)
		fail(w, http.StatusUnauthorized, err.Error())
		return
	}
	need, err := s.keys.secondStep(u)
	if err != nil {
		_ = s.w.Journal(u.Name, "login.key.missing", nil)
		fail(w, http.StatusUnauthorized, err.Error())
		return
	}
	if need {
		tok := token()
		s.keys.mu.Lock()
		for k, p := range s.keys.pending {
			if s.cfg.Now().Sub(p.at) > 2*time.Minute {
				delete(s.keys.pending, k)
			}
		}
		s.keys.pending[tok] = pendingLogin{user: u, at: s.cfg.Now()}
		s.keys.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]string{"next": "key", "pending": tok})
		return
	}
	s.openSession(w, r, u, "login")
}

// openSession tells the instance self-watch (E7), journals the login (E18:
// the emergency account is journaled and alerted), then opens the session.
// Every way in goes through it: password+TOTP, physical key, directory.
func (s *Server) openSession(w http.ResponseWriter, r *http.Request, u User, kind string) {
	ip := remoteIP(r, s.cfg.BehindApicu)
	s.cfg.Watch.Login(u.Name, ip, "principale", true)
	if u.BreakGlass {
		kind = "login.breakglass" // E18: the emergency account, journaled and alerted
	}
	if err := s.w.Journal(u.Name, kind, map[string]string{"role": u.Role, "ip": ip}); err != nil {
		fail(w, http.StatusServiceUnavailable, "journal indisponible : connexion refusée")
		return
	}
	if u.BreakGlass {
		s.breakGlassAlert(context.Background(), u.Name)
	}
	id, ss := s.sessions.New(u, s.cfg.Now())
	http.SetCookie(w, &http.Cookie{Name: "ghost_session", Value: id, Path: "/", HttpOnly: true, Secure: s.cfg.Secure, SameSite: http.SameSiteStrictMode, MaxAge: 8 * 3600}) // #nosec G124 -- Secure follows the console's TLS setting (always on behind TLS); HttpOnly and SameSite are set
	writeJSON(w, http.StatusOK, map[string]string{"user": u.Name, "role": u.Role, "csrf": ss.CSRF})
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie("ghost_session"); err == nil {
		s.sessions.End(c.Value)
	}
	http.SetCookie(w, &http.Cookie{Name: "ghost_session", Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: s.cfg.Secure, SameSite: http.SameSiteStrictMode}) // #nosec G124 -- Secure follows the console's TLS setting (always on behind TLS); HttpOnly and SameSite are set
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) me(w http.ResponseWriter, r *http.Request) {
	ss := sessionOf(r)
	lang := ss.Lang
	if lang == "" {
		lang = i18n.Default
	}
	writeJSON(w, http.StatusOK, map[string]any{"user": ss.User, "role": ss.Role, "csrf": ss.CSRF, "org": s.w.Org, "daemon": s.cfg.DaemonSock != "" || s.demo, "demo": s.demo,
		"lang": lang, "languages": i18n.Languages, "country": s.w.Authorities()})
}

// act journals then runs a change; a journal failure refuses it.
func (s *Server) act(w http.ResponseWriter, r *http.Request, kind string, data map[string]string, f func() (any, error)) {
	if err := s.w.Journal(sessionOf(r).User, kind, data); err != nil {
		fail(w, http.StatusServiceUnavailable, "journal indisponible : action refusée")
		return
	}
	v, err := f()
	if err != nil {
		if failRefusal(w, err) {
			return
		}
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, v)
}

func (s *Server) daemon(w http.ResponseWriter, r *http.Request) {
	if s.demo {
		ops := map[string]string{"blue/status": ctl.OpBlueStatus, "blue/health": ctl.OpBlueHealth, "blue/sources/health": ctl.OpBlueSourcesHealth, "blue/alerts": ctl.OpBlueAlerts}
		s.demoDaemon(w, ops[r.PathValue("op")])
		return
	}
	if s.cfg.DaemonSock == "" {
		fail(w, http.StatusServiceUnavailable, "démon GHOST non relié (option -ghostd-sock)")
		return
	}
	ops := map[string]string{"mandates": ctl.OpMandateList, "engines": ctl.OpEngines, "modules": ctl.OpModules,
		"blue/status": ctl.OpBlueStatus, "blue/health": ctl.OpBlueHealth, "blue/sources/health": ctl.OpBlueSourcesHealth, "blue/alerts": ctl.OpBlueAlerts, "verify": ctl.OpVerify}
	op, ok := ops[r.PathValue("op")]
	if !ok {
		fail(w, http.StatusNotFound, "opération inconnue")
		return
	}
	var payload any
	if op == ctl.OpBlueAlerts {
		payload = ctl.BlueAlertsRequest{Limit: 200}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	raw, err := ctl.Call(ctx, s.cfg.DaemonSock, op, sessionOf(r).User, payload)
	if err != nil {
		code := http.StatusBadGateway
		var re *ctl.RemoteError
		if errors.As(err, &re) {
			code = http.StatusForbidden
		}
		fail(w, code, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(raw)
}

func fetchCert(ctx context.Context, host string) (*x509.Certificate, error) {
	d := tls.Dialer{NetDialer: &net.Dialer{Timeout: 8 * time.Second}, Config: pqtls.Prefer(&tls.Config{ServerName: host, MinVersion: tls.VersionTLS12,
		InsecureSkipVerify: true})} // #nosec G402 -- the leaf is read to report its state; the chain is verified below
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, "443"))
	if err != nil {
		return nil, err
	}
	defer c.Close()
	certs := c.(*tls.Conn).ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return nil, errors.New("aucun certificat")
	}
	pool := x509.NewCertPool()
	for _, x := range certs[1:] {
		pool.AddCert(x)
	}
	if _, err := certs[0].Verify(x509.VerifyOptions{Intermediates: pool, CurrentTime: certs[0].NotBefore.Add(time.Minute)}); err != nil {
		return nil, fmt.Errorf("chaîne non reconnue : %v", err)
	}
	return certs[0], nil
}

func (s *Server) domain(w http.ResponseWriter, r *http.Request) {
	var in struct{ Domain string }
	if err := readJSON(r, 1024, &in); err != nil {
		fail(w, http.StatusBadRequest, "requête invalide")
		return
	}
	if !s.busy.TryLock() {
		fail(w, http.StatusTooManyRequests, "une analyse est déjà en cours")
		return
	}
	defer s.busy.Unlock()
	s.act(w, r, "domain.check", map[string]string{"domain": in.Domain}, func() (any, error) {
		rep, err := domaincheck.Run(r.Context(), in.Domain, domaincheck.Options{Resolver: net.DefaultResolver, Cert: fetchCert, Now: s.cfg.Now()})
		if err != nil {
			return nil, err
		}
		return rep, s.w.SaveDomain(rep)
	})
}

// Sessions lists the live sessions of the main console (for the instance
// console, E7).
func (s *Server) Sessions() []Session { return s.sessions.List(s.cfg.Now()) }
