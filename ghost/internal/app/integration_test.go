// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package app

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/approval"
	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/egress"
	"github.com/SamGhosted/SENTINEL/ghost/internal/mandate"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/orchestrator"
	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
)

// The end-to-end tests below run the production assembly: file ledger,
// decision point, approval service, orchestrator and egress controller on the
// same stores. Targets are in TEST-NET-1 (RFC 5737): nothing answers there.
const (
	itRange = "192.0.2.0/24"
	itHost  = "192.0.2.10"
)

type itKeys map[string]mandate.SignerKey

func (k itKeys) SignerKey(_ context.Context, org, id string) (mandate.SignerKey, error) {
	if sk, ok := k[org+"/"+id]; ok {
		return sk, nil
	}
	return mandate.SignerKey{}, mandate.ErrKeyNotFound
}

// itEngine opens an egress session with its token and then runs after.
type itEngine struct {
	eg       *egress.Controller
	executed atomic.Int64 // Execute calls, counted before the session opens
	sessions atomic.Int64 // egress sessions actually opened by Execute
	opened   chan *egress.Session
	after    func(ctx context.Context, s *egress.Session) (orchestrator.Result, error)
}

func (e *itEngine) Describe() orchestrator.Description {
	return orchestrator.Description{Name: "net", Version: "test"}
}

func (e *itEngine) Plan(context.Context, orchestrator.Objective) ([]model.ActionRequest, error) {
	return nil, nil
}

func (e *itEngine) Execute(ctx context.Context, tok model.ExecutionToken, _ model.ActionRequest) (orchestrator.Result, error) {
	e.executed.Add(1)
	s, err := e.eg.Open(ctx, tok)
	if err != nil {
		return orchestrator.Result{}, err
	}
	e.sessions.Add(1)
	e.opened <- s
	if e.after == nil {
		_ = itDial(s)
		return orchestrator.Result{Summary: "done"}, nil
	}
	return e.after(ctx, s)
}

func itDial(s *egress.Session) error {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	c, err := s.DialContext(ctx, "tcp", net.JoinHostPort(itHost, "80"))
	if err == nil {
		_ = c.Close()
	}
	return err
}

type itEnv struct {
	t   *testing.T
	a   *App
	eng *itEngine
	// m1 is the main mandate (org1, up to L3); m2 belongs to another
	// organisation.
	priv ed25519.PrivateKey
	keys *gatedKeys
}

func (e *itEnv) signed(m model.Mandate) model.Mandate {
	e.t.Helper()
	sig, err := mandate.Sign(m, "officer", "k1", e.priv, time.Now())
	if err != nil {
		e.t.Fatal(err)
	}
	m.Signatories = []model.Signature{sig}
	return m
}

func newITEnv(t *testing.T, opts ...func(*Config)) *itEnv {
	t.Helper()
	now := time.Now().UTC()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader) // throwaway test key
	keys := itKeys{}
	for _, org := range []string{"org1", "org2"} {
		keys[org+"/k1"] = mandate.SignerKey{OrgID: org, Signer: "officer", KeyID: "k1", PublicKey: pub}
	}
	st := policy.NewMemStore()
	st.PutAsset(model.Asset{ID: "a-net", OrgID: "org1", Kind: model.AssetIPRange, Identifier: itRange})
	st.PutProof(model.OwnershipProof{AssetID: "a-net", Method: model.ProofDNSTXT,
		VerifiedAt: now.Add(-time.Hour), ExpiresAt: now.Add(time.Hour), Valid: true})
	st.AddOperator("m1", "alice")
	st.AddApprover("m1", "bob", policy.ProviderApprover)
	st.AddApprover("m1", "dave", policy.ClientApprover)
	st.AddApprover("m2", "frank", policy.ClientApprover)
	st.PutTechnique("net", "probe-L2", policy.TechniqueInfo{MinLevel: model.L2, DefaultPorts: []int{80}})
	st.PutTechnique("net", "probe-L3", policy.TechniqueInfo{MinLevel: model.L3, DefaultPorts: []int{80}})

	env := &itEnv{t: t, priv: priv, keys: &gatedKeys{keys: keys}}
	env.eng = &itEngine{opened: make(chan *egress.Session, 4)}
	dir := t.TempDir()
	cfg := Config{
		DataDir: dir, KeyPath: filepath.Join(dir, "k", "dev.key"), Stores: st, MandateKeys: env.keys,
		Dialer:         net.Dialer{Timeout: 200 * time.Millisecond},
		InstanceAdmins: []string{"erin"},
		Engines: []EngineFactory{func(eg *egress.Controller) orchestrator.Engine {
			env.eng.eg = eg
			return env.eng
		}},
	}
	for _, o := range opts {
		o(&cfg)
	}
	a, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	env.a = a
	for _, m := range []model.Mandate{
		{ID: "m1", OrgID: "org1", AssetIDs: []string{"a-net"}, MaxLevel: model.L3, Version: 1,
			NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
			Rules: model.RulesOfEngagement{MaxRequestsPerSecond: 50, SOCContact: "soc@client.invalid"}},
		{ID: "m2", OrgID: "org2", AssetIDs: []string{"a-other"}, MaxLevel: model.L2, Version: 1,
			NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)},
	} {
		if err := a.Mandates.Publish(context.Background(), env.signed(m), now); err != nil {
			t.Fatal(err)
		}
	}
	return env
}

func itRequest(id string, level model.Level) model.ActionRequest {
	return model.ActionRequest{
		ID: id, MandateID: "m1", Engine: "net", Technique: "probe-" + level.String(), RequestedBy: "alice",
		Targets: []string{itRange}, Level: level, Justification: "authorised check",
		Params:    map[string]string{"rate_rps": "10"},
		CreatedAt: time.Now().UTC().Truncate(time.Second),
	}
}

// entries closes the app (final checkpoint) and returns the verified ledger.
func (e *itEnv) entries() []audit.Entry {
	e.t.Helper()
	if err := e.a.Close(context.Background()); err != nil {
		e.t.Fatal(err)
	}
	return verifyKeys(e.t, e.a)
}

func kinds(es []audit.Entry, requestID string) []string {
	var out []string
	for _, e := range es {
		if e.Event.RequestID == requestID {
			out = append(out, e.Event.Kind)
		}
	}
	return out
}

func indexOf(t *testing.T, ks []string, kind string) int {
	t.Helper()
	i := slices.Index(ks, kind)
	if i < 0 {
		t.Fatalf("no %q in %v", kind, ks)
	}
	return i
}

// An allowed action goes all the way, and the ledger shows every step in
// order, journaled before the next one; the verified ledger is intact.
func TestAllowedActionRunsToTheEnd(t *testing.T) {
	env := newITEnv(t)
	out, err := env.a.Submit(context.Background(), itRequest("r-ok", model.L2))
	if err != nil || out.Status != orchestrator.StatusExecuted {
		t.Fatalf("submit: %v %+v", err, out)
	}
	if env.eng.executed.Load() != 1 {
		t.Fatal("engine did not run")
	}
	ks := kinds(env.entries(), "r-ok")
	prev := -1
	for _, k := range []string{"request.received", "decision", "token.issued", "execution.start", "egress.session.opened", "egress.connect", "egress.session.closed", "execution.finish"} {
		i := indexOf(t, ks, k)
		if i <= prev {
			t.Fatalf("%q out of order in %v", k, ks)
		}
		prev = i
	}
}

// A refused action never reaches the engine; the refusal is journaled.
func TestDeniedActionDoesNotRun(t *testing.T) {
	env := newITEnv(t)
	ctx := context.Background()
	outside := itRequest("r-scope", model.L2)
	outside.Targets = []string{"198.51.100.9"}
	unknown := itRequest("r-nomandate", model.L2)
	unknown.MandateID = "nope"
	toohigh := itRequest("r-level", model.L3)
	toohigh.Level = model.L4 // above the mandate
	for _, r := range []model.ActionRequest{outside, unknown, toohigh} {
		out, err := env.a.Submit(ctx, r)
		if err != nil || out.Status != orchestrator.StatusDenied {
			t.Fatalf("%s: %v %+v", r.ID, err, out)
		}
	}
	if env.eng.executed.Load() != 0 {
		t.Fatal("engine ran for a refused or unapproved action")
	}
	es := env.entries()
	for _, id := range []string{"r-scope", "r-nomandate", "r-level"} {
		ks := kinds(es, id)
		indexOf(t, ks, "decision")
		indexOf(t, ks, "request.denied")
		if slices.Contains(ks, "execution.start") {
			t.Fatalf("%s started: %v", id, ks)
		}
	}
}

// L3 waits for an approval bound to the exact request, then runs.
func TestApprovalRequiredFromL3(t *testing.T) {
	env := newITEnv(t)
	ctx := context.Background()
	req := itRequest("r-l3", model.L3)
	announce(env.a.Stores, "m1", req.ID, req.Technique, policy.NotifySOC)
	if out, err := env.a.Submit(ctx, req); err != nil || out.Status != orchestrator.StatusAwaitingApproval {
		t.Fatalf("before approval: %v %+v", err, out)
	}
	if _, err := env.a.Approvals.Approve(ctx, req, "alice", model.Signature{}); !errors.Is(err, approval.ErrSelfApproval) {
		t.Fatalf("the requester approved their own request: %v", err)
	}
	if _, err := env.a.Approvals.Approve(ctx, req, "bob", model.Signature{}); err != nil {
		t.Fatal(err)
	}
	other := req
	other.Params = map[string]string{"rate_rps": "10", "ports": "22"}
	if out, err := env.a.Submit(ctx, other); err != nil || out.Status != orchestrator.StatusAwaitingApproval {
		t.Fatalf("approval of A released A': %v %+v", err, out)
	}
	if env.eng.executed.Load() != 0 {
		t.Fatal("ran before the approval of this request")
	}
	if out, err := env.a.Submit(ctx, req); err != nil || out.Status != orchestrator.StatusExecuted {
		t.Fatalf("after approval: %v %+v", err, out)
	}
	// The start is recorded in the shared approval store: no more revocation.
	if err := env.a.Approvals.Revoke(ctx, req, "bob"); err == nil {
		t.Fatal("approval revoked after the action started")
	}
}

// Each kill switch scope, engaged by its authority while an engine that
// ignores cancellation is running, cuts the execution's egress.
func TestKillSwitchStopsRunningExecution(t *testing.T) {
	cases := []struct {
		scope string
		who   string
		do    func(*itEnv, string) error
	}{
		{"organisation", "dave", func(e *itEnv, who string) error {
			return e.a.Approvals.EngageOrganisation(context.Background(), "org1", who)
		}},
		{"mandate", "dave", func(e *itEnv, who string) error {
			return e.a.Approvals.EngageMandate(context.Background(), "m1", who)
		}},
		{"instance", "erin", func(e *itEnv, who string) error {
			return e.a.Approvals.EngageInstance(context.Background(), who)
		}},
	}
	for _, c := range cases {
		t.Run(c.scope, func(t *testing.T) {
			env := newITEnv(t)
			release, result := make(chan struct{}), make(chan error, 1)
			env.eng.after = func(context.Context, *egress.Session) (orchestrator.Result, error) {
				s := <-env.eng.opened // reuse the session opened by Execute
				<-release             // ignores ctx on purpose: a faulty engine
				result <- itDial(s)
				return orchestrator.Result{}, nil
			}
			done := make(chan error, 1)
			go func() {
				_, err := env.a.Submit(context.Background(), itRequest("r-kill", model.L2))
				done <- err
			}()
			// Wait for the session itself, not just the Execute call: under
			// load the kill switch could otherwise land between the call
			// and Open, Open is (rightly) refused, and the engine never runs.
			waitFor(t, func() bool { return env.eng.sessions.Load() == 1 })
			if err := c.do(env, c.who); err != nil {
				t.Fatal(err)
			}
			engaged := time.Now()
			time.Sleep(time.Second)
			close(release)
			if err := recvErr(t, result); !errors.Is(err, egress.ErrDenied) && !errors.Is(err, egress.ErrSessionEnded) {
				t.Fatalf("egress let the engine through after the kill switch: %v", err)
			}
			if err := recvErr(t, done); !errors.Is(err, orchestrator.ErrInterrupted) {
				t.Fatalf("execution not interrupted: %v", err)
			}
			for _, e := range env.entries() {
				if e.Event.Kind == "egress.connect" && e.Event.Time.After(engaged) {
					t.Fatalf("connection journaled after the kill switch: %+v", e.Event)
				}
			}
		})
	}
}

// recvErr fails the test instead of hanging the whole run when nothing
// arrives.
func recvErr(t *testing.T, c <-chan error) error {
	t.Helper()
	select {
	case err := <-c:
		return err
	case <-time.After(30 * time.Second):
		t.Fatal("timed out waiting for a result")
		return nil
	}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		if cond() {
			return
		}
	}
	t.Fatal("timed out")
}

// Nobody engages a scope they have no authority over: not another
// organisation's client, not an operator or a provider approver, not an
// organisation signatory for the whole instance.
func TestKillAuthority(t *testing.T) {
	env := newITEnv(t)
	ctx := context.Background()
	svc := env.a.Approvals
	for _, who := range []string{"frank", "alice", "bob", "mallory", "dave", "org1"} {
		if err := svc.EngageInstance(ctx, who); !errors.Is(err, approval.ErrForbidden) {
			t.Fatalf("instance by %q: %v", who, err)
		}
	}
	for _, who := range []string{"frank", "alice", "bob", "erin", "mallory"} {
		if err := svc.EngageOrganisation(ctx, "org1", who); !errors.Is(err, approval.ErrForbidden) {
			t.Fatalf("organisation by %q: %v", who, err)
		}
		if err := svc.EngageMandate(ctx, "m1", who); !errors.Is(err, approval.ErrForbidden) {
			t.Fatalf("mandate by %q: %v", who, err)
		}
	}
	if on, _ := env.a.ApprovalData.Engaged(ctx, "org1"); on {
		t.Fatal("kill switch engaged by an unauthorised subject")
	}
	// The client of org2 stops org2 only.
	if err := svc.EngageOrganisation(ctx, "org2", "frank"); err != nil {
		t.Fatal(err)
	}
	if on, _ := env.a.ApprovalData.Engaged(ctx, "org1"); on {
		t.Fatal("org2 stopped org1")
	}
}

// The decision point, the orchestrator and the approval service read the
// mandate book: a suspension is seen by all, and publishing a signed version
// does not lift it. An unsigned mandate never enters.
func TestMandateBookIsTheSingleTruth(t *testing.T) {
	env := newITEnv(t)
	ctx := context.Background()
	now := time.Now().UTC()
	if err := env.a.Approvals.EngageMandate(ctx, "m1", "dave"); err != nil {
		t.Fatal(err)
	}
	m, err := env.a.Mandates.Mandate(ctx, "m1")
	if err != nil || !m.Suspended {
		t.Fatalf("book: %v suspended=%v", err, m.Suspended)
	}
	v2, err := mandate.Amend(m, func(m *model.Mandate) { m.Rules.MaxRequestsPerSecond = 60 })
	if err != nil {
		t.Fatal(err)
	}
	v2.Suspended = false
	if err := env.a.Mandates.Publish(ctx, env.signed(v2), now); err != nil {
		t.Fatal(err)
	}
	if m, _ := env.a.Mandates.Mandate(ctx, "m1"); !m.Suspended || m.Version != 2 {
		t.Fatalf("after amendment: version %d suspended=%v", m.Version, m.Suspended)
	}
	out, err := env.a.Submit(ctx, itRequest("r-suspended", model.L2))
	if err != nil || out.Status != orchestrator.StatusDenied || env.eng.executed.Load() != 0 {
		t.Fatalf("suspended mandate: %v %+v", err, out)
	}
	unsigned := model.Mandate{ID: "m3", OrgID: "org1", AssetIDs: []string{"a-net"}, MaxLevel: model.L1, Version: 1,
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
	if err := env.a.Mandates.Publish(ctx, unsigned, now); err == nil {
		t.Fatal("unsigned mandate accepted")
	}
	if _, err := env.a.Mandates.Mandate(ctx, "m3"); !errors.Is(err, policy.ErrNotFound) {
		t.Fatalf("unsigned mandate visible: %v", err)
	}
}

// The assembly cannot be built with an engine that skips the hooks: the
// production orchestrator requires them.
func TestAssemblyRequiresGuards(t *testing.T) {
	env := newITEnv(t)
	if env.a.Egress == nil || env.a.ApprovalData == nil {
		t.Fatal("hooks not wired")
	}
	_, err := orchestrator.New(orchestrator.Config{RequireGuards: true})
	if err == nil {
		t.Fatal("orchestrator accepted an empty configuration")
	}
}

// announce records the campaign frame (§12.1) an L3 request is judged
// against: one technique, a wide window.
func announce(s *policy.MemStore, mandate, campaign, technique string, kind policy.NotificationKind) {
	s.RecordCampaignNotification(model.Campaign{
		ID: campaign, MandateID: mandate, Techniques: []string{technique},
		NotBefore: time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC), NotAfter: time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC),
	}, kind)
}
