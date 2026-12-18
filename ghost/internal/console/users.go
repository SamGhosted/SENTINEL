// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package console

import (
	"bytes"
	"encoding/base64"
	"errors"
	"image/png"
	"net/http"
	"sort"

	"github.com/pquerna/otp"
	"golang.org/x/crypto/bcrypt"
)

// User management from the console (administrators only): every change is
// journaled before it is made, and a new secret is shown once.

func (s *Server) userRoutes() {
	s.mux.HandleFunc("GET /api/users", s.need(RoleAdmin, s.usersList))
	s.mux.HandleFunc("POST /api/users", s.need(RoleAdmin, s.usersCreate))
	s.mux.HandleFunc("POST /api/users/reset", s.need(RoleAdmin, s.usersReset))
	s.mux.HandleFunc("POST /api/users/disable", s.need(RoleAdmin, s.usersDisable))
}

func (s *Server) usersList(w http.ResponseWriter, _ *http.Request) {
	l, err := s.w.Accounts.List()
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	sort.Slice(l, func(i, j int) bool { return l[i].Name < l[j].Name })
	writeJSON(w, http.StatusOK, l)
}

// enrolment is what a new or reset account is handed, once.
type enrolment struct {
	User     string `json:"user"`
	Password string `json:"password"`
	URI      string `json:"otp_uri"`
	Key      string `json:"otp_key"`
	QR       string `json:"otp_qr"` // data: URL of a PNG
}

func newEnrolment(name, pw, uri string) (enrolment, error) {
	k, err := otp.NewKeyFromURL(uri)
	if err != nil {
		return enrolment{}, err
	}
	img, err := k.Image(256, 256)
	if err != nil {
		return enrolment{}, err
	}
	var b bytes.Buffer
	if err := png.Encode(&b, img); err != nil {
		return enrolment{}, err
	}
	return enrolment{User: name, Password: pw, URI: uri, Key: k.Secret(), QR: "data:image/png;base64," + base64.StdEncoding.EncodeToString(b.Bytes())}, nil
}

func (s *Server) usersCreate(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name, Role string
		Invite     bool
	}
	if err := readJSON(r, 1024, &in); err != nil || in.Name == "" {
		fail(w, http.StatusBadRequest, "nom et rôle requis")
		return
	}
	if in.Role != RoleAdmin && in.Role != RoleAnalyst && in.Role != RoleReader {
		fail(w, http.StatusBadRequest, "rôle : admin, analyste ou lecteur")
		return
	}
	if in.Invite {
		s.act(w, r, "user.invite", map[string]string{"user": in.Name, "role": in.Role}, func() (any, error) {
			return s.inviteAnswer(in.Name, in.Role, false)
		})
		return
	}
	s.act(w, r, "user.add", map[string]string{"user": in.Name, "role": in.Role}, func() (any, error) {
		pw, uri, err := s.w.Accounts.Create(in.Name, in.Role)
		if err != nil {
			return nil, err
		}
		return newEnrolment(in.Name, pw, uri)
	})
}

func (s *Server) usersReset(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name   string
		Invite bool
	}
	if err := readJSON(r, 1024, &in); err != nil || in.Name == "" {
		fail(w, http.StatusBadRequest, "nom requis")
		return
	}
	if in.Invite {
		s.act(w, r, "user.reset.invite", map[string]string{"user": in.Name}, func() (any, error) {
			return s.inviteAnswer(in.Name, "", true)
		})
		return
	}
	s.act(w, r, "user.reset", map[string]string{"user": in.Name}, func() (any, error) {
		pw, uri, err := s.w.Accounts.Reset(in.Name)
		if err != nil {
			return nil, err
		}
		return newEnrolment(in.Name, pw, uri)
	})
}

func (s *Server) usersDisable(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name     string
		Disabled bool
	}
	if err := readJSON(r, 1024, &in); err != nil || in.Name == "" {
		fail(w, http.StatusBadRequest, "nom requis")
		return
	}
	if in.Name == sessionOf(r).User && in.Disabled {
		fail(w, http.StatusBadRequest, "impossible de désactiver votre propre compte")
		return
	}
	s.act(w, r, "user.disable", map[string]string{"user": in.Name, "disabled": map[bool]string{true: "oui", false: "non"}[in.Disabled]}, func() (any, error) {
		return map[string]string{"message": "compte mis à jour"}, s.w.Accounts.SetDisabled(in.Name, in.Disabled)
	})
}

// ErrNoUser: the account does not exist.
var ErrNoUser = errors.New("compte inconnu")

// Reset gives an account a new password and a new TOTP key (lost phone or
// password); the previous ones stop working at once.
func (a *Accounts) Reset(name string) (password, otpURI string, err error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	m, err := a.load()
	if err != nil {
		return "", "", err
	}
	u, ok := m[name]
	if !ok {
		return "", "", ErrNoUser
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
	u.Hash, u.TOTP = string(h), key.Secret()
	m[name] = u
	return password, key.URL(), a.save(m)
}

// SetDisabled turns an account off (no login) or back on.
func (a *Accounts) SetDisabled(name string, off bool) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	m, err := a.load()
	if err != nil {
		return err
	}
	u, ok := m[name]
	if !ok {
		return ErrNoUser
	}
	u.Disabled = off
	m[name] = u
	return a.save(m)
}

// inviteAnswer creates or resets an account by first-access link; the
// interface turns the token into a link with its own address.
func (s *Server) inviteAnswer(name, role string, reset bool) (any, error) {
	tok, err := s.w.Accounts.Invite(name, role, reset, s.cfg.Now())
	if err != nil {
		return nil, err
	}
	return map[string]any{"user": name, "token": tok, "expires": s.cfg.Now().Add(InviteValidity).UTC()}, nil
}
