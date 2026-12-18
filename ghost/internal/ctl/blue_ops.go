// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package ctl

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/notify"
	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
)

// Operations of the exploitation (palier D8).
const (
	OpBlueHealth = "blue.health"

	// JournalAccessRefused: an identity asked for another organization's
	// data (multi-client isolation).
	JournalAccessRefused = "blue.access.refused"
)

// buildNotifier reads the channels from the environment and the routes
// from world.json. Routes without their channel refuse the start; channels
// without a route are only warned. Its ledger entries (deliveries failed
// for good) are written from its own goroutines: under the operation lock,
// like the connectors.
func (s *Server) buildNotifier(cfg *WorldBlue, warn func(string)) (*notify.Notifier, error) {
	getenv := s.cfg.Getenv
	if getenv == nil {
		getenv = os.Getenv
	}
	chans, err := notify.ChannelsFromEnv(getenv, func() time.Time { return s.clock.Now() })
	if err != nil {
		return nil, fmt.Errorf("ctl: blue notifications: %w", err)
	}
	hb, every, err := notify.HeartbeatFromEnv(getenv)
	if err != nil {
		return nil, fmt.Errorf("ctl: blue notifications: %w", err)
	}
	journal := func(ctx context.Context, kind, mandateID, who string, data map[string]string) error {
		s.op.RLock()
		defer s.op.RUnlock()
		return s.blueJournal(ctx, kind, mandateID, who, data)
	}
	loc := time.UTC
	if cfg.Notify != nil && cfg.Notify.Timezone != "" {
		l, err := notify.LoadZone(cfg.Notify.Timezone)
		if err != nil {
			return nil, fmt.Errorf("ctl: blue notifications: %w", err)
		}
		loc = l
	}
	consoleURL := getenv(notify.EnvConsoleURL)
	if err := s.buildEscalator(cfg, chans, journal, loc, consoleURL); err != nil {
		return nil, err
	}
	var routes []notify.Route
	if cfg.Notify != nil {
		routes = cfg.Notify.Routes
	}
	if len(routes) == 0 && hb == nil {
		if len(chans) > 0 {
			warn("blue notification channels are configured in the environment but world.json declares no route (blue.notify.routes): nothing is notified")
		}
		return nil, nil
	}
	ncfg := notify.Config{Routes: routes, Channels: chans, Journal: journal, Clock: func() time.Time { return s.clock.Now() },
		QueueDir: filepath.Join(s.cfg.DataDir, "blue-notify"), Location: loc, ConsoleURL: consoleURL}
	if hb != nil {
		ncfg.Heartbeat, ncfg.HeartbeatEvery = hb, every
	}
	n, err := notify.New(ncfg)
	if err != nil {
		return nil, fmt.Errorf("ctl: blue notifications: %w", err)
	}
	return n, nil
}

// loadAnalysts reads the identities' organizations (multi-client), and
// the experts' time-limited grants (E17).
func (s *Server) loadAnalysts(cfg *WorldBlue) error {
	if err := s.loadGrants(); err != nil {
		return err
	}
	if len(cfg.Analysts) == 0 {
		s.analysts = nil
		return nil
	}
	s.analysts = map[string]map[string]bool{}
	for _, a := range cfg.Analysts {
		n, ok := policy.NormalizeSubject(a.Subject)
		if !ok || len(a.Orgs) == 0 {
			return fmt.Errorf("world: blue: analyst %q needs a valid identity and at least one organization", a.Subject)
		}
		if s.analysts[n] == nil {
			s.analysts[n] = map[string]bool{}
		}
		for _, o := range a.Orgs {
			s.analysts[n][o] = true
		}
	}
	return nil
}

// ErrOtherOrg refuses access to another organization's data.
var ErrOtherOrg = errors.New("blue: this identity may not read this organization's data (world.json blue.analysts)")

// mayRead checks that who may read org's data: always without declared
// analysts (single client), always for an instance administrator, else
// only for the analyst's organizations. A refusal is journaled.
func (s *Server) mayRead(ctx context.Context, who, org string) error {
	if s.analysts == nil {
		return nil
	}
	n, ok := policy.NormalizeSubject(who)
	if ok && (s.blueAdmins[n] || s.analysts[n][org] || s.grantedOrgs(who, s.clock.Now())[org]) {
		return nil
	}
	jerr := s.journal(ctx, JournalAccessRefused, "", "", who, map[string]string{"org": org})
	return errors.Join(ErrOtherOrg, jerr)
}

// readableOrgs returns the organizations who may read (nil: all).
func (s *Server) readableOrgs(who string) map[string]bool {
	if s.analysts == nil {
		return nil
	}
	n, ok := policy.NormalizeSubject(who)
	if ok && s.blueAdmins[n] {
		return nil
	}
	out := map[string]bool{}
	for o := range s.analysts[n] {
		out[o] = true
	}
	for o := range s.grantedOrgs(who, s.clock.Now()) {
		out[o] = true // E17: a valid, time-limited grant from the client
	}
	return out
}

// HealthCheck is one check of blue.health.
type HealthCheck struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail,omitempty"`
}

// BlueHealth tells a supervisor whether the instance works (status "ok")
// or works with a known loss ("degraded"): what to alert on, or fail over
// on (an active/passive pair shares nothing but this check).
type BlueHealth struct {
	Status string        `json:"status"` // ok, degraded
	Checks []HealthCheck `json:"checks"`
	At     time.Time     `json:"at"`
}

// blueHealth runs the checks. It needs no identity (a supervisor polls
// it) and returns no client data.
func (s *Server) blueHealth(ctx context.Context) (any, error) {
	mon, err := s.requireBlue(ctx, "supervisor")
	if err != nil {
		return nil, err
	}
	h := BlueHealth{Status: "ok", At: s.clock.Now().UTC()}
	add := func(name string, ok bool, detail string) {
		h.Checks = append(h.Checks, HealthCheck{Name: name, OK: ok, Detail: detail})
		if !ok {
			h.Status = "degraded"
		}
	}
	pending := mon.Detector.Pending()
	add("ledger", pending == 0, map[bool]string{true: "", false: strconv.Itoa(pending) + " alert(s) waiting for the ledger"}[pending == 0])
	if s.store != nil {
		st := s.store.Stats()
		add("event_store", st.Broken == "" && st.ExpireError == "", strings.TrimSpace(st.Broken+" "+st.ExpireError))
	} else {
		add("event_store", false, "disabled: events kept in memory only")
	}
	for _, c := range s.connectorStatus() {
		add("connector:"+c.Source, c.Running, c.Stopped)
	}
	if s.notifier != nil {
		for _, st := range s.notifier.Stats() {
			ok := st.Dropped == 0 && st.Failed == 0
			add("notify:"+st.Channel, ok, map[bool]string{true: "", false: fmt.Sprintf("%d failed, %d dropped; last error: %s", st.Failed, st.Dropped, st.LastError)}[ok])
		}
	}
	gs := s.guard.State()
	add("responses", !gs.Halted, map[bool]string{true: "", false: "emergency stop engaged by " + gs.By}[!gs.Halted])
	ds := mon.Detector.Stats()
	add("detection", ds.Dropped == 0 && ds.Evicted == 0, map[bool]string{true: "", false: fmt.Sprintf("%d alert(s) dropped, %d live state(s) evicted", ds.Dropped, ds.Evicted)}[ds.Dropped == 0 && ds.Evicted == 0])
	return h, nil
}
