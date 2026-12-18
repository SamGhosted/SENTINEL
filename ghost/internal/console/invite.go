package console

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
	"golang.org/x/crypto/bcrypt"
)

// First access by link: instead of a password and a TOTP key copied from a
// terminal or handed over by an administrator, a new (or reset) account
// gets a one-time link. Whoever opens it chooses the password, scans the QR
// code shown on the page and confirms with a first code; the link then
// stops working. The link is the credential until it is used: it is
// valid 72 hours, only its SHA-256 is stored, and it travels in the URL
// fragment (never sent to the server in a request line or a log).

// InviteValidity is how long a first-access link stays usable.
const InviteValidity = 72 * time.Hour

var errInvite = errors.New("lien de premier accès invalide, déjà utilisé ou expiré : demandez-en un nouveau à un administrateur")

func inviteDigest(token string) string {
	s := sha256.Sum256([]byte(token))
	return hex.EncodeToString(s[:])
}

// Invite creates the account (or, with reset, resets an existing one) in
// the pending state and returns its first-access token. The account cannot
// log in until the link is used.
func (a *Accounts) Invite(name, role string, reset bool, now time.Time) (string, error) {
	if !userRe.MatchString(name) {
		return "", errors.New("console: user name: lowercase letters, digits, . _ -")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	m, err := a.load()
	if err != nil {
		return "", err
	}
	u, exists := m[name]
	switch {
	case reset && !exists:
		return "", ErrNoUser
	case !reset && exists:
		return "", errors.New("console: user exists")
	case !reset:
		if role != RoleAdmin && role != RoleAnalyst && role != RoleReader && role != RoleInstance {
			return "", errors.New("console: role must be admin, analyste or lecteur")
		}
		u = User{Name: name, Role: role}
	}
	// An unusable password until the link is used.
	h, err := bcrypt.GenerateFromPassword([]byte(randomPassword()+randomPassword()), 12)
	if err != nil {
		return "", err
	}
	key, err := newTOTPKey(name)
	if err != nil {
		return "", err
	}
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	token := base64.RawURLEncoding.EncodeToString(b[:])
	u.Hash, u.TOTP = string(h), key.Secret()
	u.InviteHash, u.InviteUntil = inviteDigest(token), now.Add(InviteValidity).UTC()
	m[name] = u
	return token, a.save(m)
}

// pending finds the account a token belongs to (caller holds the lock).
func (a *Accounts) pending(m map[string]User, token string, now time.Time) (User, bool) {
	if len(token) < 40 || len(token) > 64 {
		return User{}, false
	}
	d := inviteDigest(token)
	for _, u := range m {
		if u.InviteHash != "" && subtle.ConstantTimeCompare([]byte(u.InviteHash), []byte(d)) == 1 && now.Before(u.InviteUntil) && !u.Disabled {
			return u, true
		}
	}
	return User{}, false
}

// InviteInfo returns the account and its TOTP enrolment for a valid link.
func (a *Accounts) InviteInfo(token string, now time.Time) (User, string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	m, err := a.load()
	if err != nil {
		return User{}, "", err
	}
	u, ok := a.pending(m, token, now)
	if !ok {
		return User{}, "", errInvite
	}
	k, err := otp.NewKeyFromURL(totpURL(u.Name, u.TOTP))
	if err != nil {
		return User{}, "", err
	}
	return u, k.URL(), nil
}

// Accept ends the first access: the chosen password and a first valid code
// from the scanned key. The link stops working.
func (a *Accounts) Accept(token, password, code string, now time.Time) (User, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	m, err := a.load()
	if err != nil {
		return User{}, err
	}
	u, ok := a.pending(m, token, now)
	if !ok {
		return User{}, errInvite
	}
	if err := passwordPolicy(u.Name, password); err != nil {
		return User{}, err
	}
	if !totp.Validate(strings.TrimSpace(code), u.TOTP) {
		return User{}, errors.New("code de double authentification incorrect : vérifiez l'heure du téléphone et saisissez le code affiché maintenant")
	}
	h, err := bcrypt.GenerateFromPassword([]byte(password), 12)
	if err != nil {
		return User{}, err
	}
	u.Hash, u.InviteHash, u.InviteUntil = string(h), "", time.Time{}
	m[u.Name] = u
	return u, a.save(m)
}

func passwordPolicy(name, pw string) error {
	switch {
	case len(pw) < 12:
		return errors.New("mot de passe trop court : 12 caractères au moins (une phrase de passe convient)")
	case len(pw) > 128:
		return errors.New("mot de passe trop long : 128 caractères au plus")
	case strings.Contains(strings.ToLower(pw), strings.ToLower(name)):
		return errors.New("le mot de passe ne doit pas contenir le nom du compte")
	}
	return nil
}

func totpURL(name, secret string) string {
	return "otpauth://totp/GHOST:" + name + "?algorithm=SHA1&digits=6&issuer=GHOST&period=30&secret=" + secret
}

// Routes: no session (the link is the credential), no CSRF token needed
// since nothing is done on behalf of a logged-in user.
func (s *Server) inviteRoutes() {
	s.mux.HandleFunc("POST /api/enrol/info", func(w http.ResponseWriter, r *http.Request) {
		var in struct{ Token string }
		if err := readJSON(r, 1024, &in); err != nil {
			fail(w, http.StatusBadRequest, errInvite.Error())
			return
		}
		u, uri, err := s.w.Accounts.InviteInfo(in.Token, s.cfg.Now())
		if err != nil {
			fail(w, http.StatusNotFound, errInvite.Error())
			return
		}
		e, err := newEnrolment(u.Name, "", uri)
		if err != nil {
			fail(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"user": u.Name, "role": u.Role, "org": s.w.Org, "otp_key": e.Key, "otp_qr": e.QR, "otp_uri": e.URI, "expires": u.InviteUntil})
	})
	s.mux.HandleFunc("POST /api/enrol/accept", func(w http.ResponseWriter, r *http.Request) {
		var in struct{ Token, Password, Code string }
		if err := readJSON(r, 4096, &in); err != nil {
			fail(w, http.StatusBadRequest, errInvite.Error())
			return
		}
		u, _, err := s.w.Accounts.InviteInfo(in.Token, s.cfg.Now())
		if err != nil {
			fail(w, http.StatusNotFound, errInvite.Error())
			return
		}
		// Journaled before the account changes (fail closed).
		if err := s.w.Journal(u.Name, "user.first_access", map[string]string{"ip": remoteIP(r, s.cfg.BehindApicu)}); err != nil {
			fail(w, http.StatusServiceUnavailable, "journal indisponible : rien n'a été changé")
			return
		}
		if _, err := s.w.Accounts.Accept(in.Token, in.Password, in.Code, s.cfg.Now()); err != nil {
			_ = s.w.Journal(u.Name, "user.first_access.refused", map[string]string{"reason": err.Error()})
			fail(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"user": u.Name, "message": "Compte activé : connectez-vous avec votre mot de passe et le code de votre application."})
	})
}
