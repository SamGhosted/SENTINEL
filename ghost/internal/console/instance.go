// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package console

import (
	"context"
	"crypto/ed25519"
	"embed"
	"errors"
	"io/fs"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/selfguard"
)

//go:embed instanceui
var instanceFS embed.FS

// InstanceConfig configures the instance administration console (E7): a
// separate listener, its own accounts with the "instance" role and
// mandatory two-factor authentication, and an address allow list.
type InstanceConfig struct {
	Workspace *Workspace
	Main      *Server // the main console, for its sessions and accounts
	Watch     *SelfWatch
	Allow     []netip.Prefix // addresses allowed; empty refuses everyone
	// Manifest is the signed release manifest and the release key; the
	// programs are checked against it periodically.
	Manifest    string
	ManifestKey ed25519.PublicKey
	// Ledgers are verified continuously (the console's journal, ghostd's).
	Ledgers []LedgerCheck
	Secure  bool
	Every   time.Duration // checks period (default 5 min)
	Now     func() time.Time
}

// LedgerCheck is a ledger to verify and its keys.
type LedgerCheck struct {
	Name string
	Dir  string
	Keys []ed25519.PublicKey
}

// LedgerState is the latest verification of a ledger.
type LedgerState struct {
	Name    string `json:"name"`
	OK      bool   `json:"ok"`
	Entries uint64 `json:"entries"`
	Checked string `json:"checked"`
	Detail  string `json:"detail"`
}

// Instance is the instance console.
type Instance struct {
	cfg      InstanceConfig
	accounts *Accounts
	sessions Sessions
	mux      *http.ServeMux
	mu       sync.Mutex
	files    []selfguard.FileState
	ledgers  []LedgerState
	checked  time.Time
}

// NewInstance builds the instance console.
func NewInstance(cfg InstanceConfig) (*Instance, error) {
	if cfg.Workspace == nil || cfg.Main == nil {
		return nil, errors.New("console: the instance console needs the workspace and the main console")
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Every <= 0 {
		cfg.Every = 5 * time.Minute
	}
	dir := filepath.Join(cfg.Workspace.Dir, "instance")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	in := &Instance{cfg: cfg, accounts: accountsAt(dir), mux: http.NewServeMux()}
	sub, _ := fs.Sub(instanceFS, "instanceui")
	in.mux.Handle("GET /", http.FileServerFS(sub))
	in.mux.HandleFunc("POST /api/login", in.login)
	in.mux.HandleFunc("POST /api/logout", in.logout)
	in.mux.HandleFunc("GET /api/state", in.need(in.state))
	in.mux.HandleFunc("POST /api/check", in.need(in.checkNow))
	return in, nil
}

// Accounts is the instance console's own account store.
func (in *Instance) Accounts() *Accounts { return in.accounts }

// Run checks the programs and the ledgers until ctx ends.
func (in *Instance) Run(ctx context.Context) {
	in.Check()
	t := time.NewTicker(in.cfg.Every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			in.Check()
		}
	}
}

// Check verifies the programs against the manifest and every ledger; a
// failure raises an alert.
func (in *Instance) Check() {
	var files []selfguard.FileState
	if in.cfg.Manifest != "" {
		raw, err := os.ReadFile(in.cfg.Manifest)
		var m selfguard.Manifest
		if err == nil {
			m, err = selfguard.Open(raw, in.cfg.ManifestKey)
		}
		if err != nil {
			files = []selfguard.FileState{{Path: in.cfg.Manifest, Detail: "manifeste non vérifié : " + err.Error()}}
		} else {
			files = selfguard.Check(m)
		}
	}
	var ls []LedgerState
	for _, l := range in.cfg.Ledgers {
		st := LedgerState{Name: l.Name, Checked: in.cfg.Now().UTC().Format(time.RFC3339)}
		rep, err := audit.Verify(l.Dir, l.Keys)
		if err != nil {
			st.Detail = err.Error()
		} else {
			st.OK, st.Entries, st.Detail = true, rep.Entries, "chaîne et signatures vérifiées"
		}
		ls = append(ls, st)
	}
	in.mu.Lock()
	in.files, in.ledgers, in.checked = files, ls, in.cfg.Now()
	in.mu.Unlock()
	for _, f := range files {
		if !f.OK {
			in.raise("integrity", f.Path+" : "+f.Detail)
		}
	}
	for _, l := range ls {
		if !l.OK {
			in.raise("ledger", "registre "+l.Name+" : "+l.Detail)
		}
	}
}

func (in *Instance) raise(kind, what string) {
	if in.cfg.Watch == nil {
		return
	}
	in.cfg.Watch.mu.Lock()
	in.cfg.Watch.alert(SelfAlert{At: in.cfg.Now(), Kind: kind, What: what})
	in.cfg.Watch.mu.Unlock()
}

// ServeHTTP applies the address list before anything.
func (in *Instance) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ip := remoteIP(r, false)
	a, err := netip.ParseAddr(ip)
	allowed := false
	for _, p := range in.cfg.Allow {
		allowed = allowed || err == nil && p.Contains(a.Unmap())
	}
	if !allowed {
		in.cfg.Watch.Refused(ip, "d'instance")
		_ = in.cfg.Workspace.Journal("instance", "instance.refused", map[string]string{"ip": ip})
		http.Error(w, "adresse non autorisée", http.StatusForbidden)
		return
	}
	h := w.Header()
	h.Set("Content-Security-Policy", csp)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cache-Control", "no-store")
	if in.cfg.Secure {
		h.Set("Strict-Transport-Security", "max-age=31536000")
	}
	in.mux.ServeHTTP(w, r)
}

type instCtx struct{}

func (in *Instance) need(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie("ghost_instance")
		if err != nil {
			fail(w, http.StatusUnauthorized, "connexion requise")
			return
		}
		ss, ok := in.sessions.Get(c.Value, in.cfg.Now())
		if !ok || ss.Role != RoleInstance {
			fail(w, http.StatusUnauthorized, "session expirée")
			return
		}
		if r.Method != http.MethodGet && !sameToken(r.Header.Get("X-Ghost-CSRF"), ss.CSRF) {
			fail(w, http.StatusForbidden, "jeton CSRF invalide")
			return
		}
		h(w, r.WithContext(context.WithValue(r.Context(), instCtx{}, ss)))
	}
}

func (in *Instance) login(w http.ResponseWriter, r *http.Request) {
	var x struct{ User, Password, Code string }
	if err := readJSON(r, 4096, &x); err != nil {
		fail(w, http.StatusBadRequest, "requête invalide")
		return
	}
	ip := remoteIP(r, false)
	u, err := in.accounts.Check(strings.ToLower(strings.TrimSpace(x.User)), x.Password, strings.TrimSpace(x.Code), in.cfg.Now())
	if err == nil && u.Role != RoleInstance {
		err = errors.New("compte sans le rôle d'administrateur d'instance")
	}
	if err != nil {
		_ = in.cfg.Workspace.Journal(x.User, "instance.login.failed", map[string]string{"ip": ip})
		in.cfg.Watch.Login(x.User, ip, "d'instance", false)
		fail(w, http.StatusUnauthorized, err.Error())
		return
	}
	if err := in.cfg.Workspace.Journal(u.Name, "instance.login", map[string]string{"ip": ip}); err != nil {
		fail(w, http.StatusServiceUnavailable, "journal indisponible : connexion refusée")
		return
	}
	in.cfg.Watch.Login(u.Name, ip, "d'instance", true)
	id, ss := in.sessions.New(u, in.cfg.Now())
	http.SetCookie(w, &http.Cookie{Name: "ghost_instance", Value: id, Path: "/", HttpOnly: true, Secure: in.cfg.Secure, SameSite: http.SameSiteStrictMode, MaxAge: 8 * 3600}) // #nosec G124 -- Secure follows the console's TLS setting (always on behind TLS); HttpOnly and SameSite are set
	writeJSON(w, http.StatusOK, map[string]string{"user": u.Name, "csrf": ss.CSRF})
}

func (in *Instance) logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie("ghost_instance"); err == nil {
		in.sessions.End(c.Value)
	}
	http.SetCookie(w, &http.Cookie{Name: "ghost_instance", Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: in.cfg.Secure, SameSite: http.SameSiteStrictMode}) // #nosec G124 -- Secure follows the console's TLS setting (always on behind TLS); HttpOnly and SameSite are set
	w.WriteHeader(http.StatusNoContent)
}

// State is what the instance console shows.
type State struct {
	Org       string                `json:"org"`
	Now       string                `json:"now"`
	Watch     Watch                 `json:"watch"`
	Sessions  []Session             `json:"sessions"`
	Accounts  []Account             `json:"accounts"`
	Instance  []Account             `json:"instance_accounts"`
	Programs  []selfguard.FileState `json:"programs"`
	Ledgers   []LedgerState         `json:"ledgers"`
	Checked   string                `json:"checked"`
	Resources selfguard.Resources   `json:"resources"`
}

func (in *Instance) snapshot() State {
	st := State{Org: in.cfg.Workspace.Org, Now: in.cfg.Now().UTC().Format(time.RFC3339), Sessions: in.cfg.Main.Sessions(),
		Resources: selfguard.Snapshot(in.cfg.Workspace.Dir)}
	if in.cfg.Watch != nil {
		st.Watch = in.cfg.Watch.Snapshot(100)
	}
	st.Accounts, _ = in.cfg.Workspace.Accounts.List()
	st.Instance, _ = in.accounts.List()
	in.mu.Lock()
	st.Programs, st.Ledgers = in.files, in.ledgers
	if !in.checked.IsZero() {
		st.Checked = in.checked.UTC().Format(time.RFC3339)
	}
	in.mu.Unlock()
	return st
}

func (in *Instance) state(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, in.snapshot())
}

func (in *Instance) checkNow(w http.ResponseWriter, r *http.Request) {
	ss, _ := r.Context().Value(instCtx{}).(*Session)
	if err := in.cfg.Workspace.Journal(ss.User, "instance.check", nil); err != nil {
		fail(w, http.StatusServiceUnavailable, "journal indisponible : action refusée")
		return
	}
	in.Check()
	writeJSON(w, http.StatusOK, in.snapshot())
}
