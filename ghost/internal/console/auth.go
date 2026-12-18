// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package console is GHOST's unified console (docs/ghost/CONSOLE.md): one
// professional interface over every module — audit, vulnerabilities,
// conformity, governance, NIS2, Apicu (firewall and WAF), Blue Team,
// reports — sharing one workspace and one journal.
//
// Security: accounts with bcrypt passwords and mandatory TOTP
// (multi-factor), roles, short sessions in HttpOnly SameSite=Strict
// cookies, a CSRF token on every change, lockout after failures, every
// change journaled in a signed ledger BEFORE it is applied (fail closed),
// a strict Content-Security-Policy and no third-party script.
package console

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"time"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
	"golang.org/x/crypto/bcrypt"
)

// Roles.
const (
	RoleAdmin   = "admin"    // everything, including Apicu policies and accounts
	RoleAnalyst = "analyste" // runs analyses, manages incidents and reports
	RoleReader  = "lecteur"  // reads only
	// RoleInstance administers the GHOST instance itself (E7): it only
	// exists in the instance console's own account store, and has no
	// right in the main console.
	RoleInstance = "instance"
)

// User is an account.
type User struct {
	Name     string `json:"name"`
	Role     string `json:"role"`
	Hash     string `json:"hash"`
	TOTP     string `json:"totp"` // secret (base32)
	Disabled bool   `json:"disabled"`
	// BreakGlass marks a local emergency account (E18): usable when the
	// directory is down, every login journaled and alerted.
	BreakGlass bool `json:"break_glass,omitempty"`
	// Lang is the user's language (E19; empty: French).
	Lang string `json:"lang,omitempty"`
	// InviteHash is the SHA-256 of a first-access link not used yet
	// (invite.go): the account cannot log in until it is.
	InviteHash  string    `json:"invite_hash,omitempty"`
	InviteUntil time.Time `json:"invite_until,omitempty"`
}

var userRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{1,40}$`)

// Accounts stores users in users.json (mode 0600).
type Accounts struct {
	path string
	mu   sync.Mutex
	fail map[string][]time.Time
}

func (a *Accounts) load() (map[string]User, error) {
	m := map[string]User{}
	raw, err := os.ReadFile(a.path)
	if errors.Is(err, os.ErrNotExist) {
		return m, nil
	}
	if err != nil {
		return nil, err
	}
	return m, json.Unmarshal(raw, &m)
}

func (a *Accounts) save(m map[string]User) error {
	raw, _ := json.MarshalIndent(m, "", "  ")
	tmp := a.path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, a.path)
}

func randomPassword() string {
	var b [18]byte
	_, _ = rand.Read(b[:])
	return base64.RawURLEncoding.EncodeToString(b[:])
}

// Create adds a user and returns the one-time password and the TOTP
// enrolment URI (for an authenticator application).
func (a *Accounts) Create(name, role string) (password, otpURI string, err error) {
	if !userRe.MatchString(name) {
		return "", "", errors.New("console: user name: lowercase letters, digits, . _ -")
	}
	if role != RoleAdmin && role != RoleAnalyst && role != RoleReader && role != RoleInstance {
		return "", "", errors.New("console: role must be admin, analyste or lecteur")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	m, err := a.load()
	if err != nil {
		return "", "", err
	}
	if _, ok := m[name]; ok {
		return "", "", errors.New("console: user exists")
	}
	password = randomPassword()
	h, err := bcrypt.GenerateFromPassword([]byte(password), 12)
	if err != nil {
		return "", "", err
	}
	key, err := newTOTPKey(name)
	if err != nil {
		return "", "", err
	}
	m[name] = User{Name: name, Role: role, Hash: string(h), TOTP: key.Secret()}
	return password, key.URL(), a.save(m)
}

// ErrLocked: too many failures for this account.
var ErrLocked = errors.New("too many failed attempts: wait 15 minutes")

// Check verifies password and TOTP code. Failures are counted per account
// (5 in 15 minutes lock it) and the answer never says which factor failed.
func (a *Accounts) Check(name, password, code string, now time.Time) (User, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.fail == nil {
		a.fail = map[string][]time.Time{}
	}
	var recent []time.Time
	for _, t := range a.fail[name] {
		if now.Sub(t) < 15*time.Minute {
			recent = append(recent, t)
		}
	}
	a.fail[name] = recent
	if len(recent) >= 5 {
		return User{}, ErrLocked
	}
	m, err := a.load()
	if err != nil {
		return User{}, err
	}
	u, ok := m[name]
	hash := u.Hash
	if !ok {
		hash = dummyHash() // same cost for unknown users: no account enumeration by timing
	}
	pwOK := bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) == nil
	otpOK := ok && totp.Validate(code, u.TOTP)
	if !ok || u.Disabled || u.InviteHash != "" || !pwOK || !otpOK {
		a.fail[name] = append(a.fail[name], now)
		return User{}, errors.New("identifiants ou code incorrects")
	}
	delete(a.fail, name)
	return u, nil
}

// Session is a logged-in user.
type Session struct {
	User    string
	Role    string
	Lang    string
	CSRF    string
	Created time.Time
	Seen    time.Time
}

// Sessions are kept in memory: a restart logs everyone out.
type Sessions struct {
	mu sync.Mutex
	m  map[string]*Session
}

func token() string {
	var b [32]byte
	_, _ = rand.Read(b[:])
	return base64.RawURLEncoding.EncodeToString(b[:])
}

// New opens a session; it returns its cookie value.
func (s *Sessions) New(u User, now time.Time) (string, *Session) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m == nil {
		s.m = map[string]*Session{}
	}
	id := token()
	ss := &Session{User: u.Name, Role: u.Role, Lang: u.Lang, CSRF: token(), Created: now, Seen: now}
	s.m[id] = ss
	return id, ss
}

// Get returns a live session: 8 hours at most, 30 minutes idle.
func (s *Sessions) Get(id string, now time.Time) (*Session, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ss, ok := s.m[id]
	if !ok {
		return nil, false
	}
	if now.Sub(ss.Created) > 8*time.Hour || now.Sub(ss.Seen) > 30*time.Minute {
		delete(s.m, id)
		return nil, false
	}
	ss.Seen = now
	return ss, true
}

// End closes a session.
func (s *Sessions) End(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.m, id)
}

func sameToken(a, b string) bool {
	return len(a) == len(b) && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func can(role, need string) bool {
	rank := map[string]int{RoleReader: 1, RoleAnalyst: 2, RoleAdmin: 3}
	return rank[role] >= rank[need]
}

func accountsAt(dir string) *Accounts { return &Accounts{path: filepath.Join(dir, "users.json")} }

var (
	dummyOnce sync.Once
	dummy     string
)

func dummyHash() string {
	dummyOnce.Do(func() {
		h, _ := bcrypt.GenerateFromPassword([]byte(randomPassword()), 12)
		dummy = string(h)
	})
	return dummy
}

// List returns the live sessions, without their tokens.
func (s *Sessions) List(now time.Time) []Session {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Session
	for id, ss := range s.m {
		if now.Sub(ss.Created) > 8*time.Hour || now.Sub(ss.Seen) > 30*time.Minute {
			delete(s.m, id)
			continue
		}
		c := *ss
		c.CSRF = ""
		out = append(out, c)
	}
	return out
}

// Account is a user as listed to an administrator (no secret).
type Account struct {
	Name     string `json:"name"`
	Role     string `json:"role"`
	Disabled bool   `json:"disabled"`
	// Pending: the first-access link has not been used yet.
	Pending bool `json:"pending,omitempty"`
}

// List returns the accounts.
func (a *Accounts) List() ([]Account, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	m, err := a.load()
	if err != nil {
		return nil, err
	}
	var out []Account
	for _, u := range m {
		out = append(out, Account{Name: u.Name, Role: u.Role, Disabled: u.Disabled, Pending: u.InviteHash != ""})
	}
	return out, nil
}

func newTOTPKey(name string) (*otp.Key, error) {
	return totp.Generate(totp.GenerateOpts{Issuer: "GHOST", AccountName: name})
}
