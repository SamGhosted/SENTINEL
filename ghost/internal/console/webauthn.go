// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package console

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

// Physical keys and passkeys (evolution E18), with the go-webauthn library
// (decision P8). A user who registered a key must present it after the
// password and the TOTP code; with RequireAdminKey, an administrator
// without a key is refused (the break-glass account excepted, journaled
// and alerted).

// KeysConfig enables WebAuthn.
type KeysConfig struct {
	RPID            string   // the console's host name, e.g. ghost.labo
	Origins         []string // https://ghost.labo:8770
	RequireAdminKey bool
}

type keyStore struct {
	path string
	mu   sync.Mutex
}

type keyUser struct {
	Handle []byte                `json:"handle"`
	Creds  []webauthn.Credential `json:"creds"`
}

func (k *keyStore) load() (map[string]keyUser, error) {
	m := map[string]keyUser{}
	b, err := os.ReadFile(k.path)
	if errors.Is(err, os.ErrNotExist) {
		return m, nil
	}
	if err != nil {
		return nil, err
	}
	return m, json.Unmarshal(b, &m)
}

func (k *keyStore) save(m map[string]keyUser) error {
	b, _ := json.MarshalIndent(m, "", "  ")
	return writeAtomic(k.path, b)
}

// waUser adapts an account to go-webauthn.
type waUser struct {
	name string
	ku   keyUser
}

func (u waUser) WebAuthnID() []byte                         { return u.ku.Handle }
func (u waUser) WebAuthnName() string                       { return u.name }
func (u waUser) WebAuthnDisplayName() string                { return u.name }
func (u waUser) WebAuthnCredentials() []webauthn.Credential { return u.ku.Creds }

type keys struct {
	wa      *webauthn.WebAuthn
	cfg     KeysConfig
	store   *keyStore
	mu      sync.Mutex
	pending map[string]pendingLogin         // after password+TOTP, waiting for the key
	regs    map[string]webauthn.SessionData // user -> registration ceremony
	broken  error                           // configuration refused
}

type pendingLogin struct {
	user    User
	at      time.Time
	session *webauthn.SessionData
}

func newKeys(w *Workspace, c KeysConfig) (*keys, error) {
	if c.RPID == "" || len(c.Origins) == 0 {
		return nil, nil
	}
	wa, err := webauthn.New(&webauthn.Config{RPID: c.RPID, RPDisplayName: "GHOST", RPOrigins: c.Origins,
		AuthenticatorSelection: protocol.AuthenticatorSelection{UserVerification: protocol.VerificationPreferred}})
	if err != nil {
		return nil, err
	}
	return &keys{wa: wa, cfg: c, store: &keyStore{path: w.path("webauthn.json")}, pending: map[string]pendingLogin{}, regs: map[string]webauthn.SessionData{}}, nil
}

func (k *keys) user(name string) (waUser, error) {
	k.store.mu.Lock()
	defer k.store.mu.Unlock()
	m, err := k.store.load()
	if err != nil {
		return waUser{}, err
	}
	ku := m[name]
	if len(ku.Handle) == 0 {
		ku.Handle = make([]byte, 32)
		if _, err := rand.Read(ku.Handle); err != nil {
			return waUser{}, err
		}
		m[name] = ku
		if err := k.store.save(m); err != nil {
			return waUser{}, err
		}
	}
	return waUser{name: name, ku: ku}, nil
}

// secondStep tells what the password+TOTP login still needs.
func (k *keys) secondStep(u User) (need bool, err error) {
	if k == nil {
		return false, nil
	}
	if k.broken != nil {
		return false, errors.New("configuration des clés physiques invalide : " + k.broken.Error())
	}
	wu, err := k.user(u.Name)
	if err != nil {
		return false, err
	}
	switch {
	case len(wu.ku.Creds) > 0:
		return true, nil
	case u.Role == RoleAdmin && k.cfg.RequireAdminKey && !u.BreakGlass:
		return false, errors.New("un administrateur doit se connecter avec sa clé physique : aucune clé enregistrée pour ce compte (utiliser le compte de secours pour en enregistrer une)")
	}
	return false, nil
}

func (s *Server) keyRoutes() {
	s.mux.HandleFunc("POST /api/keys/register/begin", s.need(RoleReader, s.keyRegisterBegin))
	s.mux.HandleFunc("POST /api/keys/register/finish", s.need(RoleReader, s.keyRegisterFinish))
	s.mux.HandleFunc("POST /api/login/key/begin", s.keyLoginBegin)
	s.mux.HandleFunc("POST /api/login/key/finish", s.keyLoginFinish)
}

func (s *Server) keyRegisterBegin(w http.ResponseWriter, r *http.Request) {
	if s.keys == nil || s.keys.broken != nil {
		fail(w, http.StatusNotFound, "clés physiques non configurées (option -webauthn-rpid)")
		return
	}
	ss := sessionOf(r)
	u, err := s.keys.user(ss.User)
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	var excl []protocol.CredentialDescriptor
	for _, c := range u.ku.Creds {
		excl = append(excl, c.Descriptor())
	}
	opts, sd, err := s.keys.wa.BeginRegistration(u, webauthn.WithExclusions(excl))
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.keys.mu.Lock()
	s.keys.regs[ss.User] = *sd
	s.keys.mu.Unlock()
	writeJSON(w, http.StatusOK, opts)
}

func (s *Server) keyRegisterFinish(w http.ResponseWriter, r *http.Request) {
	if s.keys == nil || s.keys.broken != nil {
		fail(w, http.StatusNotFound, "clés physiques non configurées")
		return
	}
	ss := sessionOf(r)
	s.keys.mu.Lock()
	sd, ok := s.keys.regs[ss.User]
	delete(s.keys.regs, ss.User)
	s.keys.mu.Unlock()
	if !ok {
		fail(w, http.StatusBadRequest, "aucun enregistrement en cours")
		return
	}
	body, _ := io.ReadAll(io.LimitReader(r.Body, 64<<10))
	parsed, err := protocol.ParseCredentialCreationResponseBody(bytes.NewReader(body))
	if err != nil {
		fail(w, http.StatusBadRequest, "réponse de la clé illisible")
		return
	}
	u, err := s.keys.user(ss.User)
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	cred, err := s.keys.wa.CreateCredential(u, sd, parsed)
	if err != nil {
		fail(w, http.StatusBadRequest, "clé refusée : "+err.Error())
		return
	}
	s.act(w, r, "key.register", map[string]string{"user": ss.User, "aaguid": protocol.URLEncodedBase64(cred.Authenticator.AAGUID).String()}, func() (any, error) {
		s.keys.store.mu.Lock()
		defer s.keys.store.mu.Unlock()
		m, err := s.keys.store.load()
		if err != nil {
			return nil, err
		}
		ku := m[ss.User]
		ku.Creds = append(ku.Creds, *cred)
		m[ss.User] = ku
		return map[string]any{"keys": len(ku.Creds)}, s.keys.store.save(m)
	})
}

func (s *Server) keyLoginBegin(w http.ResponseWriter, r *http.Request) {
	var in struct{ Pending string }
	if s.keys == nil || s.keys.broken != nil || readJSON(r, 1024, &in) != nil {
		fail(w, http.StatusBadRequest, "requête invalide")
		return
	}
	s.keys.mu.Lock()
	p, ok := s.keys.pending[in.Pending]
	s.keys.mu.Unlock()
	if !ok || s.cfg.Now().Sub(p.at) > 2*time.Minute {
		fail(w, http.StatusUnauthorized, "étape expirée : recommencer la connexion")
		return
	}
	u, err := s.keys.user(p.user.Name)
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	opts, sd, err := s.keys.wa.BeginLogin(u)
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	s.keys.mu.Lock()
	p.session = sd
	s.keys.pending[in.Pending] = p
	s.keys.mu.Unlock()
	writeJSON(w, http.StatusOK, opts)
}

func (s *Server) keyLoginFinish(w http.ResponseWriter, r *http.Request) {
	if s.keys == nil || s.keys.broken != nil {
		fail(w, http.StatusBadRequest, "requête invalide")
		return
	}
	token := r.URL.Query().Get("pending")
	s.keys.mu.Lock()
	p, ok := s.keys.pending[token]
	delete(s.keys.pending, token) // one attempt per password step
	s.keys.mu.Unlock()
	if !ok || p.session == nil || s.cfg.Now().Sub(p.at) > 2*time.Minute {
		fail(w, http.StatusUnauthorized, "étape expirée : recommencer la connexion")
		return
	}
	body, _ := io.ReadAll(io.LimitReader(r.Body, 64<<10))
	parsed, err := protocol.ParseCredentialRequestResponseBody(bytes.NewReader(body))
	if err != nil {
		_ = s.w.Journal(p.user.Name, "login.key.failed", nil)
		fail(w, http.StatusUnauthorized, "réponse de la clé illisible")
		return
	}
	u, err := s.keys.user(p.user.Name)
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	cred, err := s.keys.wa.ValidateLogin(u, *p.session, parsed)
	if err != nil {
		_ = s.w.Journal(p.user.Name, "login.key.failed", map[string]string{"reason": err.Error()})
		fail(w, http.StatusUnauthorized, "clé refusée")
		return
	}
	// Keep the signature counter (a cloned key shows a counter going back).
	s.keys.store.mu.Lock()
	if m, err := s.keys.store.load(); err == nil {
		ku := m[p.user.Name]
		for i := range ku.Creds {
			if bytes.Equal(ku.Creds[i].ID, cred.ID) {
				ku.Creds[i].Authenticator = cred.Authenticator
			}
		}
		m[p.user.Name] = ku
		_ = s.keys.store.save(m)
	}
	s.keys.store.mu.Unlock()
	if cred.Authenticator.CloneWarning {
		_ = s.w.Journal(p.user.Name, "login.key.clone-warning", nil)
		fail(w, http.StatusUnauthorized, "compteur de la clé incohérent : clé peut-être copiée, connexion refusée")
		return
	}
	s.openSession(w, r, p.user, "login.key")
}
