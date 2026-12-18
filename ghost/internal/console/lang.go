// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package console

import (
	"errors"
	"net/http"
	"os"

	"github.com/SamGhosted/SENTINEL/ghost/internal/i18n"
)

// SetLang records a user's language (E19).
func (a *Accounts) SetLang(name, lang string) error {
	if !i18n.Supported(lang) {
		return errors.New("langue : fr, en, de, es ou it")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	us, err := a.load()
	if err != nil {
		return err
	}
	u, ok := us[name]
	if !ok {
		return errors.New("console: unknown user")
	}
	u.Lang = lang
	us[name] = u
	return a.save(us)
}

func (s *Server) setLang(w http.ResponseWriter, r *http.Request) {
	var in struct{ Lang string }
	if err := readJSON(r, 256, &in); err != nil {
		fail(w, http.StatusBadRequest, "requête invalide")
		return
	}
	ss := sessionOf(r)
	s.act(w, r, "user.lang", map[string]string{"lang": in.Lang}, func() (any, error) {
		if err := s.w.Accounts.SetLang(ss.User, in.Lang); err != nil {
			return nil, err
		}
		ss.Lang = in.Lang
		if lw, ok := w.(*langWriter); ok {
			lw.lang = in.Lang
		}
		return map[string]string{"lang": in.Lang}, nil
	})
}

// EnvCountry is the organisation's country (ISO 3166-1 alpha-2): the NIS2
// and GDPR texts name its authorities (E19). Default FR.
const EnvCountry = "GHOST_COUNTRY"

// Authorities are the authorities of the workspace's country.
func (w *Workspace) Authorities() i18n.Authorities {
	c := w.Country
	if c == "" {
		c = os.Getenv(EnvCountry)
	}
	a, _ := i18n.AuthoritiesOf(c)
	return a
}
