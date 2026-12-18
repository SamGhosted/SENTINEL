// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package ctl

// Opus review of the ghostd control layer (rule D16). Each test reproduces a
// weakness found during the review (CTL-Rn, see docs/ghost/GHOSTD.md) and
// checks the fix.

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
)

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) Now() time.Time      { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *fakeClock) Set(t time.Time)     { c.mu.Lock(); defer c.mu.Unlock(); c.t = t }
func (c *fakeClock) Add(d time.Duration) { c.Set(c.Now().Add(d)) }

const reviewWorld = `{
  "assets": [{"id": "a-dom", "org": "acme", "kind": "domain", "identifier": "app.acme.example"},
             {"id": "a-net", "org": "acme", "kind": "ip_range", "identifier": "198.51.100.0/24"}],
  "proofs": [{"asset": "a-dom"}, {"asset": "a-net"}],
  "operators": [{"mandate": "m-1", "subject": "alice"}],
  "approvers": [{"mandate": "m-1", "subject": "bob", "role": "provider"},
                {"mandate": "m-1", "subject": "carol", "role": "client"},
                {"mandate": "m-1", "subject": "dave", "role": "client"}],
  "notifications": [{"mandate": "m-1", "campaign": "c-1"}],
  "resolve": {"app.acme.example": ["198.51.100.7"]}
}`

type rig struct {
	t     *testing.T
	data  string
	clock *fakeClock
	warns []string
}

func newRig(t *testing.T) *rig {
	t.Helper()
	data := t.TempDir()
	if err := os.WriteFile(filepath.Join(data, WorldFile), []byte(reviewWorld), 0o600); err != nil {
		t.Fatal(err)
	}
	return &rig{t: t, data: data, clock: &fakeClock{t: time.Date(2026, 11, 4, 12, 0, 0, 0, time.UTC)}}
}

func (r *rig) cfg() Config {
	return Config{
		DataDir: r.data, KeyPath: filepath.Join(r.data, "ledger.key"), Clock: r.clock,
		Warn: func(m string) { r.warns = append(r.warns, m) },
	}
}

func (r *rig) start() *Server {
	r.t.Helper()
	s, err := NewServer(context.Background(), r.cfg())
	if err != nil {
		r.t.Fatal(err)
	}
	return s
}

func (r *rig) stop(s *Server) {
	r.t.Helper()
	if err := s.Close(context.Background()); err != nil {
		r.t.Fatal(err)
	}
}

// signed returns version v of m-1, valid until notAfter, signed by the
// development signatory (before the server starts: it reads signers.json then).
func (r *rig) signed(v int, assets []string, notAfter time.Time) model.Mandate {
	r.t.Helper()
	now := r.clock.Now()
	m := model.Mandate{
		ID: "m-1", OrgID: "acme", AssetIDs: assets, MaxLevel: model.L3, Version: v,
		NotBefore: now.Add(-time.Hour), NotAfter: notAfter,
		Rules: model.RulesOfEngagement{MaxRequestsPerSecond: 10, SOCContact: "soc@acme.invalid"},
	}
	sm, err := SignMandate(r.data, m, "officer", "k1", now)
	if err != nil {
		r.t.Fatal(err)
	}
	return sm
}

func (r *rig) op(s *Server, op, as string, data any) (json.RawMessage, error) {
	r.t.Helper()
	env := Envelope{Op: op, As: as}
	if data != nil {
		b, err := json.Marshal(data)
		if err != nil {
			r.t.Fatal(err)
		}
		env.Data = b
	}
	resp := s.dispatch(context.Background(), env)
	if !resp.OK {
		return resp.Data, errors.New(resp.Error)
	}
	return resp.Data, nil
}

func (r *rig) info(s *Server) MandateInfo {
	r.t.Helper()
	info, err := s.mandateInfo(context.Background(), "m-1")
	if err != nil {
		return MandateInfo{ID: "m-1", Suspended: true}
	}
	return info
}

func (r *rig) l1Request() RequestJSON {
	return RequestJSON{
		Mandate: "m-1", Engine: "passive", Technique: "dns-records", Targets: []string{"app.acme.example"},
		Params: map[string]string{
			"subject": "app.acme.example", "rate_rps": "1",
			"records": "app.acme.example. 300 IN TXT \"v=spf1 -all\"\n",
		},
		Level: 1, Justification: "review",
	}
}

// ran reports whether the request was executed.
func (r *rig) ran(s *Server, as string, req RequestJSON) bool {
	r.t.Helper()
	raw, err := r.op(s, OpSubmit, as, req)
	var res SubmitResult
	_ = json.Unmarshal(raw, &res)
	return err == nil && res.Status == "executed"
}

func usable(i MandateInfo) bool { return i.Active && !i.Suspended }

// CTL-R1 (high): a later version that no longer restores (here: v2 narrowed
// the window and expired) silently gave back the broader v1 after a restart:
// a scope extension the client never signed.
func TestReviewRestoreNeverFallsBackToAnOlderVersion(t *testing.T) {
	r := newRig(t)
	now := r.clock.Now()
	v1 := r.signed(1, []string{"a-dom", "a-net"}, now.Add(10*24*time.Hour))
	v2 := r.signed(2, []string{"a-dom"}, now.Add(time.Hour))
	s := r.start()
	for _, m := range []model.Mandate{v1, v2} {
		if _, err := r.op(s, OpMandatePublish, "officer", m); err != nil {
			t.Fatal(err)
		}
	}
	if !r.ran(s, "alice", r.l1Request()) {
		t.Fatal("control: the request should run under v2")
	}
	r.stop(s)

	r.clock.Add(2 * time.Hour) // v2 has expired, v1 would still be valid
	s = r.start()
	defer r.stop(s)
	if i := r.info(s); usable(i) {
		t.Fatalf("v1 came back after v2 expired: %+v", i)
	}
	if r.ran(s, "alice", r.l1Request()) {
		t.Fatal("a request ran under the superseded version")
	}
}

// CTL-R1 (variant): a damaged or misnamed mandate file is not skipped: the
// version it held would be lost and an older one used instead.
func TestReviewDamagedMandateFileStopsTheStart(t *testing.T) {
	r := newRig(t)
	v1 := r.signed(1, []string{"a-dom"}, r.clock.Now().Add(24*time.Hour))
	s := r.start()
	if _, err := r.op(s, OpMandatePublish, "officer", v1); err != nil {
		t.Fatal(err)
	}
	r.stop(s)
	for name, body := range map[string]string{"m-1.v2.json": "{not json", "renamed.json": "{}"} {
		p := filepath.Join(r.data, MandatesDir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if s, err := NewServer(context.Background(), r.cfg()); err == nil {
			_ = s.Close(context.Background())
			t.Errorf("started with %s", name)
		}
		_ = os.Remove(p)
	}
}

// CTL-R2 (high): a stop recorded for a mandate that was not reloaded (file
// removed, expired, key revoked) was dropped with a notice; publishing the
// mandate again then ran it unstopped.
func TestReviewStopOutlivesAMissingMandate(t *testing.T) {
	r := newRig(t)
	v1 := r.signed(1, []string{"a-dom"}, r.clock.Now().Add(24*time.Hour))
	s := r.start()
	if _, err := r.op(s, OpMandatePublish, "officer", v1); err != nil {
		t.Fatal(err)
	}
	if !r.ran(s, "alice", r.l1Request()) {
		t.Fatal("control: the request should run before the stop")
	}
	if _, err := r.op(s, OpKill, "carol", KillRequest{Scope: "mandate", ID: "m-1"}); err != nil {
		t.Fatal(err)
	}
	r.stop(s)
	if err := os.Remove(filepath.Join(r.data, MandatesDir, "m-1.v1.json")); err != nil {
		t.Fatal(err)
	}
	s = r.start()
	defer r.stop(s)
	_, err := r.op(s, OpMandatePublish, "officer", v1)
	if err == nil && usable(r.info(s)) {
		t.Fatal("a stopped mandate was published again and is usable")
	}
	if r.ran(s, "alice", r.l1Request()) {
		t.Fatal("a request ran under a stopped mandate")
	}
}

// CTL-R3 (high): kill.jsonl alone carried the stops across a restart. Removing
// or truncating it (or a crash between the ledger entry and the file write)
// lifted them silently, although killswitch.engaged is in the ledger.
func TestReviewStopRestoredFromTheLedger(t *testing.T) {
	for _, damage := range []string{"remove", "empty"} {
		t.Run(damage, func(t *testing.T) {
			r := newRig(t)
			v1 := r.signed(1, []string{"a-dom"}, r.clock.Now().Add(24*time.Hour))
			s := r.start()
			if _, err := r.op(s, OpMandatePublish, "officer", v1); err != nil {
				t.Fatal(err)
			}
			if _, err := r.op(s, OpKill, "carol", KillRequest{Scope: "organisation", ID: "acme"}); err != nil {
				t.Fatal(err)
			}
			if _, err := r.op(s, OpKill, "dave", KillRequest{Scope: "mandate", ID: "m-1"}); err != nil {
				t.Fatal(err)
			}
			r.stop(s)
			kf := filepath.Join(r.data, KillFile)
			if damage == "remove" {
				_ = os.Remove(kf)
			} else if err := os.WriteFile(kf, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			s = r.start()
			defer r.stop(s)
			if usable(r.info(s)) {
				t.Fatal("mandate stop lifted by damaging kill.jsonl")
			}
			if on, _ := s.App().Stores.Engaged(context.Background(), "acme"); !on {
				t.Fatal("organisation stop lifted by damaging kill.jsonl")
			}
			// The file is healed: both stops are recorded again.
			b, _ := os.ReadFile(kf)
			if !strings.Contains(string(b), `"organisation"`) || !strings.Contains(string(b), `"mandate"`) {
				t.Fatalf("kill.jsonl not healed: %q", b)
			}
		})
	}
}

// CTL-R4 (medium): every operation but verify took the shared lock, so a kill
// request queued behind a pending verify, itself waiting for a long operation
// (an engine run): the stop waited for the very action it should cut.
func TestReviewKillNeverWaitsBehindVerify(t *testing.T) {
	r := newRig(t)
	v1 := r.signed(1, []string{"a-dom"}, r.clock.Now().Add(24*time.Hour))
	s := r.start()
	defer r.stop(s)
	if _, err := r.op(s, OpMandatePublish, "officer", v1); err != nil {
		t.Fatal(err)
	}
	s.op.RLock() // an operation in flight (an engine running)
	verifyDone := make(chan struct{})
	go func() { _, _ = r.op(s, OpVerify, "", nil); close(verifyDone) }()
	time.Sleep(50 * time.Millisecond) // verify now waits for the exclusive lock
	killed := make(chan error, 1)
	go func() {
		_, err := r.op(s, OpKill, "carol", KillRequest{Scope: "mandate", ID: "m-1"})
		killed <- err
	}()
	select {
	case err := <-killed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		s.op.RUnlock()
		<-verifyDone
		t.Fatal("kill switch blocked behind verify")
	}
	s.op.RUnlock()
	<-verifyDone
}

// CTL-R5 (medium): a mandate was published in memory before being saved. When
// saving failed, the new version (possibly narrower) was in force for the run
// only and the previous one came back at the restart. A publish that cannot
// be saved is now not published at all, and never overwrites a saved version.
func TestReviewPublishSavesFirst(t *testing.T) {
	r := newRig(t)
	now := r.clock.Now()
	v1 := r.signed(1, []string{"a-dom", "a-net"}, now.Add(24*time.Hour))
	v2 := r.signed(2, []string{"a-dom"}, now.Add(24*time.Hour))
	s := r.start()
	defer r.stop(s)
	if _, err := r.op(s, OpMandatePublish, "officer", v1); err != nil {
		t.Fatal(err)
	}
	// Saving v2 cannot succeed: its file name is taken by a directory.
	if err := os.Mkdir(filepath.Join(r.data, MandatesDir, "m-1.v2.json"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := r.op(s, OpMandatePublish, "officer", v2); err == nil {
		t.Fatal("publish reported success")
	}
	if i := r.info(s); i.Version != 1 {
		t.Fatalf("v2 in force although not saved: %+v", i)
	}
	// A refused publish of an existing version leaves the saved file intact.
	before, _ := os.ReadFile(filepath.Join(r.data, MandatesDir, "m-1.v1.json"))
	other := v1
	other.AssetIDs = []string{"a-net"}
	if _, err := r.op(s, OpMandatePublish, "officer", other); err == nil {
		t.Fatal("altered v1 accepted")
	}
	after, _ := os.ReadFile(filepath.Join(r.data, MandatesDir, "m-1.v1.json"))
	if string(before) != string(after) {
		t.Fatal("saved v1 overwritten by a refused publish")
	}
}

// CTL-R6 (medium): the state files decide the scope (world.json), who signs
// mandates (signers.json) and the stops (kill.jsonl). They were read whatever
// their permissions: a file another local user can write is now refused.
func TestReviewStateFilesMustBePrivate(t *testing.T) {
	if os.PathSeparator != '/' {
		t.Skip("Unix permissions")
	}
	r := newRig(t)
	p := filepath.Join(r.data, WorldFile)
	if err := os.Chmod(p, 0o666); err != nil {
		t.Fatal(err)
	}
	if s, err := NewServer(context.Background(), r.cfg()); err == nil {
		_ = s.Close(context.Background())
		t.Fatal("started with a world-writable world.json")
	}
	if err := os.Chmod(p, 0o600); err != nil {
		t.Fatal(err)
	}
	// A symbolic link is refused too: the file must be the one in the directory.
	target := filepath.Join(t.TempDir(), "w.json")
	if err := os.WriteFile(target, []byte(reviewWorld), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(p)
	if err := os.Symlink(target, p); err != nil {
		t.Fatal(err)
	}
	if s, err := NewServer(context.Background(), r.cfg()); err == nil {
		_ = s.Close(context.Background())
		t.Fatal("started with a symlinked world.json")
	}
	_ = os.Remove(p)
	if err := os.WriteFile(p, []byte(reviewWorld), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(r.data, 0o777); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(r.data, 0o700) }()
	if s, err := NewServer(context.Background(), r.cfg()); err == nil {
		_ = s.Close(context.Background())
		t.Fatal("started in a world-writable data directory")
	}
}

// CTL-R7 (low): world.json was only partly checked: an unknown asset kind, a
// malformed identifier or fixed address, an invalid subject or a proof
// lifetime that overflows were accepted and only failed later (or not at all).
func TestReviewWorldIsCheckedAtLoad(t *testing.T) {
	bad := []string{
		`{"assets":[{"id":"a","org":"o","kind":"planet","identifier":"x"}]}`,
		`{"assets":[{"id":"a","org":"o","kind":"ip_range","identifier":"not-a-range"}]}`,
		`{"assets":[{"id":"a","org":"o","kind":"domain","identifier":"bad domain"}]}`,
		`{"resolve":{"app.acme.example":["not-an-ip"]}}`,
		`{"resolve":{"app.acme.example":[]}}`,
		`{"resolve":{"bad name":["192.0.2.1"]}}`,
		`{"operators":[{"mandate":"m","subject":"two words"}]}`,
		`{"approvers":[{"mandate":"m","subject":"x\ny","role":"client"}]}`,
		`{"instance_admins":[""]}`,
		`{"proof_ttl_hours": 9000000000000}`,
		`{"proof_ttl_hours": 100000}`,
		`{"assets":[{"id":"a","org":"*","kind":"domain","identifier":"x.example"}]}`,
	}
	for _, body := range bad {
		var w World
		err := strictDecode([]byte(body), &w)
		if err == nil {
			err = w.Apply(newStore(), time.Now())
		}
		if err == nil {
			t.Errorf("accepted %s", body)
		}
	}
	var w World
	if err := strictDecode([]byte(reviewWorld), &w); err != nil {
		t.Fatal(err)
	}
	if err := w.Apply(newStore(), time.Now()); err != nil {
		t.Fatalf("valid world refused: %v", err)
	}
}

// CTL-R8 (low): the declared identity of the envelope was journaled as given
// (control characters, any length) by mandate.publish. It is now checked like
// every subject of the core, for every operation.
func TestReviewDeclaredIdentityIsChecked(t *testing.T) {
	r := newRig(t)
	v1 := r.signed(1, []string{"a-dom"}, r.clock.Now().Add(24*time.Hour))
	s := r.start()
	defer r.stop(s)
	for _, as := range []string{"evil\nkind=forged", strings.Repeat("a", 4096), "two words"} {
		if _, err := r.op(s, OpMandatePublish, as, v1); err == nil {
			t.Errorf("identity %q accepted", as)
		}
	}
}

// Conformity: with no strong verifier, an L4 or L5 request can never gather
// its approvals through the control layer.
func TestReviewL4L5RefusedWithoutStrongVerifier(t *testing.T) {
	r := newRig(t)
	m := r.signed(1, []string{"a-dom", "a-net"}, r.clock.Now().Add(24*time.Hour))
	m.MaxLevel = model.L5
	m, err := SignMandate(r.data, m, "officer", "k1", r.clock.Now())
	if err != nil {
		t.Fatal(err)
	}
	s := r.start()
	defer r.stop(s)
	if _, err := r.op(s, OpMandatePublish, "officer", m); err != nil {
		t.Fatal(err)
	}
	for _, lvl := range []LevelJSON{4, 5} {
		req := r.l1Request()
		req.Level = lvl
		req.Params["campaign"] = "c-1"
		raw, _ := r.op(s, OpSubmit, "alice", req)
		var res SubmitResult
		if err := json.Unmarshal(raw, &res); err != nil {
			t.Fatal(err)
		}
		if res.Status == "executed" {
			t.Fatalf("L%d executed without approvals", lvl)
		}
		for _, who := range []string{"bob", "carol", "dave"} {
			if _, err := r.op(s, OpApprove, who, ApprovalRequest{Request: res.Request}); err == nil {
				t.Errorf("L%d approval by %s accepted without a strong verifier", lvl, who)
			}
		}
		raw, _ = r.op(s, OpSubmit, "", res.Request)
		if err := json.Unmarshal(raw, &res); err == nil && res.Status == "executed" {
			t.Fatalf("L%d executed", lvl)
		}
	}
}

// Conformity: the instance-wide stop is reserved to the declared instance
// administrators and is restored after a restart.
func TestReviewInstanceStop(t *testing.T) {
	r := newRig(t)
	var w map[string]any
	_ = json.Unmarshal([]byte(reviewWorld), &w)
	w["instance_admins"] = []string{"root-admin"}
	b, _ := json.Marshal(w)
	if err := os.WriteFile(filepath.Join(r.data, WorldFile), b, 0o600); err != nil {
		t.Fatal(err)
	}
	v1 := r.signed(1, []string{"a-dom"}, r.clock.Now().Add(24*time.Hour))
	s := r.start()
	if _, err := r.op(s, OpMandatePublish, "officer", v1); err != nil {
		t.Fatal(err)
	}
	if !r.ran(s, "alice", r.l1Request()) {
		t.Fatal("control: the request should run before the stop")
	}
	if _, err := r.op(s, OpKill, "carol", KillRequest{Scope: "instance"}); err == nil {
		t.Fatal("a client signatory engaged the instance stop")
	}
	if _, err := r.op(s, OpKill, "carol", KillRequest{Scope: "organisation", ID: "*"}); err == nil {
		t.Fatal("organisation scope reached the instance stop")
	}
	if _, err := r.op(s, OpKill, "root-admin", KillRequest{Scope: "instance"}); err != nil {
		t.Fatal(err)
	}
	r.stop(s)
	_ = os.Remove(filepath.Join(r.data, KillFile))
	s = r.start()
	defer r.stop(s)
	if r.ran(s, "alice", r.l1Request()) {
		t.Fatal("a request ran after the instance stop and a restart")
	}
}

// CTL-R9 (low): "params": {} and no params gave two digests (encoding/json
// tells an empty map from nil), while the echo of submit drops empty params:
// an approval given on the original file never matched the echoed request.
// CTL-R10 (low): a request without "level" reached the core at level 0 and
// its echo could not be read back. Both are now normalized or refused.
func TestReviewRequestNormalization(t *testing.T) {
	now := time.Now()
	id := func() string { return "req-1" }
	empty := RequestJSON{Mandate: "m", Level: 1, Params: map[string]string{}}.Action(now, id)
	none := RequestJSON{Mandate: "m", Level: 1}.Action(now, id)
	if empty.Digest() != none.Digest() {
		t.Fatal("empty params and no params differ in digest")
	}
	echo := RequestOf(empty).Action(now, id)
	if echo.Digest() != empty.Digest() {
		t.Fatal("the echoed request has another digest")
	}
	var r RequestJSON
	if err := strictDecode([]byte(`{"mandate":"m","engine":"e","technique":"t","targets":[],"justification":""}`), &r); err != nil {
		t.Fatal(err)
	}
	if r.Check() == nil {
		t.Fatal("request without level accepted")
	}
	rg := newRig(t)
	s := rg.start()
	defer rg.stop(s)
	if _, err := rg.op(s, OpSubmit, "alice", json.RawMessage(`{"mandate":"m-1","engine":"passive","technique":"dns-records","targets":["app.acme.example"],"justification":"x"}`)); err == nil {
		t.Fatal("submit without level accepted")
	}
}

func TestWorldDurationsBounds(t *testing.T) {
	bad := []string{
		`{"approval_l3_minutes": 1441}`, `{"approval_l4_minutes": 1441}`, `{"approval_l5_minutes": 241}`,
		`{"approval_l5_minutes": -1}`, `{"approval_l3_minutes": 9000000000000000}`, `{"proof_ttl_hours": 721}`,
	}
	for _, body := range bad {
		var w World
		if err := strictDecode([]byte(body), &w); err != nil {
			t.Fatal(err)
		}
		if w.Apply(newStore(), time.Now()) == nil {
			t.Errorf("accepted %s", body)
		}
	}
	var w World
	if err := strictDecode([]byte(`{"approval_l3_minutes": 60, "approval_l5_minutes": 240, "proof_ttl_hours": 720}`), &w); err != nil {
		t.Fatal(err)
	}
	if err := w.Apply(newStore(), time.Now()); err != nil {
		t.Fatal(err)
	}
	d := w.Durations()
	if d.ApprovalAge(model.L3) != time.Hour || d.ApprovalAge(model.L4) != 24*time.Hour || d.ApprovalAge(model.L5) != 4*time.Hour || d.Proof() != 720*time.Hour {
		t.Errorf("durations = %+v", d)
	}
	var def World
	if d := def.Durations(); d.ApprovalAge(model.L3) != 24*time.Hour || d.Proof() != 24*time.Hour {
		t.Error("default changed")
	}
}
