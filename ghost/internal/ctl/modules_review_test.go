// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package ctl

import (
	"context"
	"encoding/json"
	"errors"
	"go/parser"
	"go/token"
	"path/filepath"
	"strings"
	"testing"

	"github.com/SamGhosted/SENTINEL/ghost/internal/modules"
)

// MOD-R1 (medium): a request whose engine no module owns passed the module
// grid untouched; any engine registered outside a module would escape it.
// It is now refused, and journaled, before the decision point.
func TestModReviewUnknownEngineRefusedAndJournaled(t *testing.T) {
	r := rigWithModules(t, nil)
	s := r.startWithM1()
	defer r.stop(s)
	req := r.l1Request()
	req.Engine = "unlisted"
	raw, err := r.op(s, OpSubmit, "alice", req)
	if err == nil || !strings.Contains(err.Error(), "not attributed to any module") {
		t.Fatalf("expected a module refusal, got %v (%s)", err, raw)
	}
	if !r.ledgerHas(s, `"engine":"unlisted"`) || !r.ledgerHas(s, "module.refused") {
		t.Fatal("refusal of an unattributed engine not journaled")
	}
	var res SubmitResult
	_ = json.Unmarshal(raw, &res)
	if _, err := r.op(s, OpApprovalShow, "bob", ApprovalRequest{Request: res.Request}); err == nil ||
		!strings.Contains(err.Error(), "not attributed to any module") {
		t.Fatalf("approval on an unattributed engine: %v", err)
	}
}

// MOD-R2 (low): the refusal of an approval operation was journaled under the
// requester's name, not the approver who called it.
func TestModReviewApprovalRefusalJournalsCaller(t *testing.T) {
	r := rigWithModules(t, []string{})
	s := r.startWithM1()
	defer r.stop(s)
	raw, _ := r.op(s, OpSubmit, "alice", r.l1Request())
	var res SubmitResult
	_ = json.Unmarshal(raw, &res)
	if _, err := r.op(s, OpApprove, "bob", ApprovalRequest{Request: res.Request}); err == nil {
		t.Fatal("approval on a disabled module accepted")
	}
	if !r.ledgerHas(s, `"actor":"bob","kind":"module.refused"`) {
		t.Fatal("approval refusal not journaled under the approver")
	}
	// The refusal carries the request id given, not a fresh one.
	if !r.ledgerHas(s, `"request_id":"`+res.Request.ID+`"`) {
		t.Fatal("refusal not bound to the request id")
	}
}

// Fail closed: when the refusal cannot be journaled, the request is still
// refused, and the caller is told the journaling failed.
func TestModReviewRefusalWhenJournalFails(t *testing.T) {
	r := rigWithModules(t, []string{})
	s := r.startWithM1()
	_ = s.app.Ledger.Close()
	defer func() { _ = s.Close(context.Background()) }()
	raw, err := r.op(s, OpSubmit, "alice", r.l1Request())
	if err == nil || !strings.Contains(err.Error(), "not enabled") || !strings.Contains(err.Error(), "not journaled") {
		t.Fatalf("got %v", err)
	}
	var res SubmitResult
	_ = json.Unmarshal(raw, &res)
	if res.Status == "executed" {
		t.Fatal("executed while the refusal could not be journaled")
	}
	if err := s.RequireModule(context.Background(), modules.Blue, "", "", "x"); !errors.Is(err, modules.ErrDisabled) {
		t.Fatalf("got %v", err)
	}
}

// MOD-R3 (medium): nothing checked that every engine the instance runs is
// owned by an enabled, available module; now start-up refuses otherwise.
func TestModReviewEngineAttributionCheckedAtStart(t *testing.T) {
	set, _ := modules.Parse([]string{"red"})
	reg, err := modules.NewRegistry(fakeMod{"red", []string{"passive"}, nil})
	if err != nil {
		t.Fatal(err)
	}
	ok := map[modules.Name]error{modules.Red: nil}
	if err := checkAttribution([]EngineJSON{{Name: "passive"}}, reg, set, ok); err != nil {
		t.Fatal(err)
	}
	if err := checkAttribution([]EngineJSON{{Name: "stray"}}, reg, set, ok); err == nil {
		t.Fatal("engine without a module accepted")
	}
	none, _ := modules.Parse([]string{})
	if err := checkAttribution([]EngineJSON{{Name: "passive"}}, reg, none, ok); err == nil {
		t.Fatal("engine of a disabled module accepted")
	}
	down := map[modules.Name]error{modules.Red: modules.ErrNotAvailable}
	if err := checkAttribution([]EngineJSON{{Name: "passive"}}, reg, set, down); err == nil {
		t.Fatal("engine of an unavailable module accepted")
	}
}

type fakeMod struct {
	name    modules.Name
	engines []string
	act     error
}

func (m fakeMod) Name() modules.Name { return m.name }
func (m fakeMod) Engines() []string  { return m.engines }
func (m fakeMod) Activate() error    { return m.act }

// MOD-R4 (low): two modules claiming the same engine silently overwrote the
// attribution (the last one won). The registry now refuses it.
func TestModReviewRegistryRefusesAmbiguity(t *testing.T) {
	cases := [][]modules.Module{
		{fakeMod{"red", []string{"e"}, nil}, fakeMod{"blue", []string{"e"}, nil}},
		{fakeMod{"red", []string{"e", "e"}, nil}},
		{fakeMod{"red", []string{""}, nil}},
		{fakeMod{"red", nil, nil}, fakeMod{"red", nil, nil}},
		{fakeMod{"purple", nil, nil}},
	}
	for i, c := range cases {
		if _, err := modules.NewRegistry(c...); err == nil {
			t.Errorf("case %d accepted", i)
		}
	}
}

// The modules field of world.json is untrusted input: whatever decodes and
// passes the check parses to a set of known modules only, and is stable.
func FuzzWorldModules(f *testing.F) {
	for _, s := range []string{`{}`, `{"modules":null}`, `{"modules":[]}`, `{"modules":["red"]}`,
		`{"modules":["blue","red"]}`, `{"modules":["red","red"]}`, `{"modules":["Red"]}`, `{"modules":["red\u0000"]}`, `{"modules":"red"}`} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		var w World
		if strictDecode(b, &w) != nil {
			return
		}
		set, err := modules.Parse(w.Modules)
		if (w.check() == nil) != (err == nil) && err != nil {
			t.Fatalf("check accepted modules that Parse refuses: %q", w.Modules)
		}
		if err != nil {
			return
		}
		if w.Modules != nil && len(set.Names()) != len(w.Modules) {
			t.Fatalf("set %v does not match declaration %q", set.Names(), w.Modules)
		}
		for _, n := range set.Names() {
			if modules.Name(n) != modules.Red && modules.Name(n) != modules.Blue {
				t.Fatalf("unknown module enabled: %q", n)
			}
		}
		if w.Modules == nil && (!set.Has(modules.Red) || set.Has(modules.Blue)) {
			t.Fatal("absent field is not red only")
		}
	})
}

// MOD-R5 (low): ctl imported the red engines directly (findings adapters),
// across the module boundary. Only the modules may import engines now.
func TestModReviewCtlImportsNoEngine(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		af, err := parser.ParseFile(fset, f, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, im := range af.Imports {
			if strings.Contains(im.Path.Value, "/internal/engines/") {
				t.Errorf("%s imports %s: engines belong behind a module", f, im.Path.Value)
			}
		}
	}
}
