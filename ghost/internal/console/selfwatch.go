// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package console

import (
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/apicu"
)

// SelfWatch is GHOST watching its own console (evolution E7): login
// attempts, live connections, requests blocked by Apicu, and alerts on
// abnormal access (bursts of failures, a known account from an address
// never seen, access outside working hours, refused access to the
// instance console). Alerts are journaled through Alert.
type SelfWatch struct {
	mu        sync.Mutex
	attempts  []Attempt
	known     map[string]map[string]bool // user -> addresses that logged in
	alerts    []SelfAlert
	conns     map[string]Conn // remote address -> connection
	blocked   map[string]int  // apicu layer -> count
	lastBurst map[string]time.Time
	// Hours are the usual working hours (local time); empty: not checked.
	From, To int
	Location *time.Location
	// Alert receives each alert (journal, notification); may be nil.
	Alert func(SelfAlert)
	Now   func() time.Time
}

// Attempt is one login attempt.
type Attempt struct {
	At      time.Time `json:"at"`
	User    string    `json:"user"`
	Address string    `json:"address"`
	OK      bool      `json:"ok"`
	Console string    `json:"console"` // main or instance
}

// SelfAlert is an alert on GHOST's own access.
type SelfAlert struct {
	At      time.Time `json:"at"`
	Kind    string    `json:"kind"`
	Address string    `json:"address"`
	User    string    `json:"user,omitempty"`
	What    string    `json:"what"` // French
}

// Conn is a live connection to a console.
type Conn struct {
	Address string    `json:"address"`
	Since   time.Time `json:"since"`
	Console string    `json:"console"`
}

// NewSelfWatch makes a watch.
func NewSelfWatch() *SelfWatch {
	return &SelfWatch{known: map[string]map[string]bool{}, conns: map[string]Conn{}, blocked: map[string]int{}, lastBurst: map[string]time.Time{}, Now: time.Now}
}

const (
	maxAttempts = 2000
	maxAlerts   = 500
)

func (s *SelfWatch) alert(a SelfAlert) {
	s.alerts = append(s.alerts, a)
	if len(s.alerts) > maxAlerts {
		s.alerts = s.alerts[len(s.alerts)-maxAlerts:]
	}
	if s.Alert != nil {
		go s.Alert(a)
	}
}

// Login records an attempt and raises the alerts it calls for.
func (s *SelfWatch) Login(user, addr, console string, ok bool) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.Now()
	s.attempts = append(s.attempts, Attempt{At: now, User: user, Address: addr, OK: ok, Console: console})
	if len(s.attempts) > maxAttempts {
		s.attempts = s.attempts[len(s.attempts)-maxAttempts:]
	}
	if !ok {
		n := 0
		for i := len(s.attempts) - 1; i >= 0 && now.Sub(s.attempts[i].At) <= 10*time.Minute; i-- {
			if !s.attempts[i].OK && s.attempts[i].Address == addr {
				n++
			}
		}
		if n >= 5 && now.Sub(s.lastBurst[addr]) > 10*time.Minute {
			s.lastBurst[addr] = now
			s.alert(SelfAlert{At: now, Kind: "login-burst", Address: addr, User: user,
				What: "série d'échecs de connexion à la console " + console + " depuis " + addr + " (essais de mots de passe possibles)"})
		}
		return
	}
	k := console + "\x00" + user
	if s.known[k] == nil {
		s.known[k] = map[string]bool{}
	}
	if len(s.known[k]) > 0 && !s.known[k][addr] {
		s.alert(SelfAlert{At: now, Kind: "new-address", Address: addr, User: user,
			What: "connexion de " + user + " à la console " + console + " depuis une adresse jamais vue (" + addr + ")"})
	}
	s.known[k][addr] = true
	if s.From != s.To {
		loc := s.Location
		if loc == nil {
			loc = time.Local
		}
		h := now.In(loc).Hour()
		wd := now.In(loc).Weekday()
		if h < s.From || h >= s.To || wd == time.Saturday || wd == time.Sunday {
			s.alert(SelfAlert{At: now, Kind: "off-hours", Address: addr, User: user,
				What: "connexion de " + user + " à la console " + console + " hors des heures habituelles"})
		}
	}
}

// Refused records an access refused by the instance console's address list.
func (s *SelfWatch) Refused(addr, console string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.alert(SelfAlert{At: s.Now(), Kind: "refused-address", Address: addr,
		What: "accès à la console " + console + " refusé depuis une adresse non autorisée (" + addr + ")"})
}

// Emit receives Apicu's events (the firewall in front of the console).
func (s *SelfWatch) Emit(e apicu.Event) {
	if s == nil || e.Action != "blocked" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.blocked[e.Layer]++
}

// ConnState tracks live connections (http.Server.ConnState).
func (s *SelfWatch) ConnState(console string) func(net.Conn, http.ConnState) {
	return func(c net.Conn, st http.ConnState) {
		if s == nil {
			return
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		k := c.RemoteAddr().String()
		switch st {
		case http.StateNew:
			s.conns[k] = Conn{Address: k, Since: s.Now(), Console: console}
		case http.StateClosed, http.StateHijacked:
			delete(s.conns, k)
		}
	}
}

// Watch is a snapshot.
type Watch struct {
	Attempts []Attempt      `json:"attempts"`
	Failures int            `json:"failures_24h"`
	Alerts   []SelfAlert    `json:"alerts"`
	Conns    []Conn         `json:"connections"`
	Blocked  map[string]int `json:"apicu_blocked"`
}

// Snapshot returns the latest attempts (newest first), alerts and live
// connections.
func (s *SelfWatch) Snapshot(n int) Watch {
	s.mu.Lock()
	defer s.mu.Unlock()
	w := Watch{Blocked: map[string]int{}}
	now := s.Now()
	for i := len(s.attempts) - 1; i >= 0; i-- {
		a := s.attempts[i]
		if len(w.Attempts) < n {
			w.Attempts = append(w.Attempts, a)
		}
		if !a.OK && now.Sub(a.At) <= 24*time.Hour {
			w.Failures++
		}
	}
	for i := len(s.alerts) - 1; i >= 0 && len(w.Alerts) < n; i-- {
		w.Alerts = append(w.Alerts, s.alerts[i])
	}
	for _, c := range s.conns {
		w.Conns = append(w.Conns, c)
	}
	sort.Slice(w.Conns, func(i, j int) bool { return w.Conns[i].Since.Before(w.Conns[j].Since) })
	for k, v := range s.blocked {
		w.Blocked[k] = v
	}
	return w
}

// remoteIP is the client of a request: the connection's address, or the
// address Apicu set when the request comes from Apicu on the loopback.
func remoteIP(r *http.Request, behindApicu bool) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	if behindApicu {
		if a, err := netip.ParseAddr(host); err == nil && a.IsLoopback() {
			if xf := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xf != "" {
				if c, err := netip.ParseAddr(xf); err == nil {
					return c.String()
				}
			}
		}
	}
	return host
}
