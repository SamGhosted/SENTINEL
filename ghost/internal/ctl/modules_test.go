// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package ctl

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/modules"
)

// rigWithModules writes the review world with a "modules" declaration
// (nil = field absent).
func rigWithModules(t *testing.T, mods []string) *rig {
	t.Helper()
	r := newRig(t)
	if mods == nil {
		return r
	}
	var w map[string]any
	if err := json.Unmarshal([]byte(reviewWorld), &w); err != nil {
		t.Fatal(err)
	}
	w["modules"] = mods
	b, _ := json.Marshal(w)
	if err := os.WriteFile(filepath.Join(r.data, WorldFile), b, 0o600); err != nil {
		t.Fatal(err)
	}
	return r
}

// startWithM1 signs m-1 (the signatory must exist before the server starts),
// starts the server and publishes the mandate.
func (r *rig) startWithM1() *Server {
	r.t.Helper()
	m := r.signed(1, []string{"a-dom"}, r.clock.Now().Add(24*time.Hour))
	s := r.start()
	if _, err := r.op(s, OpMandatePublish, "officer", m); err != nil {
		r.t.Fatal(err)
	}
	return s
}

func (r *rig) ledgerHas(s *Server, needle string) bool {
	r.t.Helper()
	_ = s.app.Ledger // entries are on disk as soon as appended
	found := false
	_ = filepath.WalkDir(filepath.Join(r.data, "ledger"), func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			if b, rerr := os.ReadFile(p); rerr == nil && strings.Contains(string(b), needle) {
				found = true
			}
		}
		return nil
	})
	return found
}

func moduleStates(t *testing.T, r *rig, s *Server) map[string]ModuleJSON {
	t.Helper()
	raw, err := r.op(s, OpModules, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	var list []ModuleJSON
	if err := json.Unmarshal(raw, &list); err != nil {
		t.Fatal(err)
	}
	out := map[string]ModuleJSON{}
	for _, m := range list {
		out[m.Name] = m
	}
	return out
}

func engineNames(t *testing.T, r *rig, s *Server) []string {
	t.Helper()
	raw, err := r.op(s, OpEngines, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	var list []EngineJSON
	if err := json.Unmarshal(raw, &list); err != nil {
		t.Fatal(err)
	}
	names := []string{}
	for _, e := range list {
		names = append(names, e.Name)
	}
	return names
}

// Default (no declaration) = red only: same behavior as before modules.
func TestModulesDefaultIsRedOnly(t *testing.T) {
	r := rigWithModules(t, nil)
	s := r.startWithM1()
	defer r.stop(s)
	st := moduleStates(t, r, s)
	if !st["red"].Enabled || !st["red"].Available || st["blue"].Enabled {
		t.Fatalf("states: %+v", st)
	}
	if got := strings.Join(engineNames(t, r, s), ","); got != "active,cbom,dbaudit,detectcheck,discovery,fingerprint,investigate,ldapaudit,passive,remediate,smbaudit,snmpaudit,sshaudit,udpdiscovery,webactive,webcheck" {
		t.Fatalf("engines: %s", got)
	}
	if !r.ran(s, "alice", r.l1Request()) {
		t.Fatal("default instance must run a red request")
	}
}

// Red disabled: no engine, the request is refused and journaled.
func TestModulesRedDisabledRefusesAndJournals(t *testing.T) {
	r := rigWithModules(t, []string{})
	s := r.startWithM1()
	defer r.stop(s)
	if st := moduleStates(t, r, s); st["red"].Enabled || st["red"].Available {
		t.Fatalf("red: %+v", st["red"])
	}
	if names := engineNames(t, r, s); len(names) != 0 {
		t.Fatalf("engines with red disabled: %v", names)
	}
	raw, err := r.op(s, OpSubmit, "alice", r.l1Request())
	if err == nil || !strings.Contains(err.Error(), "not enabled") {
		t.Fatalf("expected a module refusal, got %v (%s)", err, raw)
	}
	var res SubmitResult
	_ = json.Unmarshal(raw, &res)
	if res.Status == "executed" {
		t.Fatal("executed")
	}
	if !r.ledgerHas(s, "module.refused") {
		t.Fatal("refusal not journaled")
	}
	// Approval operations on a request of a disabled module are refused too.
	_, err = r.op(s, OpApprove, "bob", ApprovalRequest{Request: res.Request})
	if err == nil || !strings.Contains(err.Error(), "not enabled") {
		t.Fatalf("approval on disabled module: %v", err)
	}
}

// Blue enabled without red: blue is available (monitoring base, C1), owns no
// engine, and red requests are refused and journaled.
func TestModulesBlueAlone(t *testing.T) {
	r := rigWithModules(t, []string{"blue"})
	s := r.start()
	defer r.stop(s)
	st := moduleStates(t, r, s)
	if !st["blue"].Enabled || !st["blue"].Available || st["red"].Enabled {
		t.Fatalf("states: %+v", st)
	}
	// Only the blue response engine (C3): no assessment engine without red.
	if got := strings.Join(engineNames(t, r, s), ","); got != "blue-response" {
		t.Fatalf("engines without red: %s", got)
	}
	if err := s.RequireModule(context.Background(), modules.Blue, "m-1", "req-x", "alice"); err != nil {
		t.Fatalf("blue: %v", err)
	}
	err := s.RequireModule(context.Background(), modules.Red, "m-1", "req-x", "alice")
	if !errors.Is(err, modules.ErrDisabled) {
		t.Fatalf("red: %v", err)
	}
	if !r.ledgerHas(s, "module.refused") {
		t.Fatal("red refusal not journaled")
	}
	warned := false
	for _, w := range r.warns {
		warned = warned || strings.Contains(w, "declares no monitoring source")
	}
	if !warned {
		t.Fatal("no start-up warning for a blue module without source")
	}
}

// Both enabled: both available, red works.
func TestModulesBothEnabled(t *testing.T) {
	r := rigWithModules(t, []string{"red", "blue"})
	s := r.startWithM1()
	defer r.stop(s)
	st := moduleStates(t, r, s)
	if !st["red"].Available || !st["blue"].Available {
		t.Fatalf("states: %+v", st)
	}
	if got := strings.Join(engineNames(t, r, s), ","); got != "active,blue-response,cbom,dbaudit,detectcheck,discovery,fingerprint,investigate,ldapaudit,passive,remediate,smbaudit,snmpaudit,sshaudit,udpdiscovery,webactive,webcheck" {
		t.Fatalf("engines: %s", got)
	}
	if !r.ran(s, "alice", r.l1Request()) {
		t.Fatal("red request must run")
	}
	for _, m := range []modules.Name{modules.Red, modules.Blue} {
		if err := s.RequireModule(context.Background(), m, "", "", "alice"); err != nil {
			t.Fatalf("%s: %v", m, err)
		}
	}
}

func TestModulesWorldValidation(t *testing.T) {
	for _, mods := range [][]string{{"purple"}, {"red", "red"}, {""}} {
		r := rigWithModules(t, mods)
		if s, err := NewServer(context.Background(), r.cfg()); err == nil {
			_ = s.Close(context.Background())
			t.Errorf("accepted modules %v", mods)
		}
	}
}

func TestModulesParse(t *testing.T) {
	if s, err := modules.Parse(nil); err != nil || !s.Has(modules.Red) || s.Has(modules.Blue) {
		t.Fatalf("default: %v %v", s, err)
	}
	if s, err := modules.Parse([]string{}); err != nil || len(s.Names()) != 0 {
		t.Fatalf("empty: %v %v", s, err)
	}
	var zero modules.Set
	if zero.Has(modules.Red) {
		t.Fatal("zero Set must enable nothing")
	}
}
