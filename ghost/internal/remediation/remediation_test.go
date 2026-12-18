// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package remediation

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
)

var (
	ctx = context.Background()
	t0  = time.Date(2026, 11, 27, 9, 0, 0, 0, time.UTC)
)

type jl struct {
	mu     sync.Mutex
	kinds  []string
	refuse bool
}

func (j *jl) j(_ context.Context, kind string, _ map[string]string) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.refuse {
		return errors.New("ledger down")
	}
	j.kinds = append(j.kinds, kind)
	return nil
}

func f(id string, sev finding.Severity) finding.Finding {
	return finding.Finding{ID: id, Engine: "confaudit", Target: "host:lnx", Rule: "ssh.root-login", Title: "Connexion root SSH autorisée", Severity: sev}
}

func set(at time.Time, complete bool, fs ...finding.Finding) finding.Set {
	return finding.Set{Source: finding.Source{Engine: "confaudit", Technique: "config-review", Targets: []string{"host:lnx"}},
		GeneratedAt: at.Format(time.RFC3339), Complete: complete, Findings: fs}
}

func open(t *testing.T, j *jl) (*Book, string) {
	p := filepath.Join(t.TempDir(), "remediation.json")
	b, err := Open(p, Policy{}, j.j)
	if err != nil {
		t.Fatal(err)
	}
	return b, p
}

func TestLifecycle(t *testing.T) {
	j := &jl{}
	b, path := open(t, j)
	res, err := b.Sync(ctx, []finding.Set{set(t0, true, f("h1", finding.High), f("m1", finding.Medium), f("l1", finding.Low), f("i1", finding.Info))}, t0)
	if err != nil || res.Created != 3 {
		t.Fatalf("%+v %v", res, err)
	}
	h, _ := b.Get("h1")
	m, _ := b.Get("m1")
	l, _ := b.Get("l1")
	if !h.Due.Equal(t0.AddDate(0, 0, 7)) || !m.Due.Equal(t0.AddDate(0, 0, 30)) || !l.Due.Equal(t0.AddDate(0, 0, 90)) || h.Status != Todo {
		t.Fatalf("%v %v %v", h.Due, m.Due, l.Due)
	}
	if _, ok := b.Get("i1"); ok {
		t.Fatal("an info finding got an action")
	}
	// Declared fixed by hand: not verified.
	owner := "équipe système"
	if a, err := b.Apply(ctx, "h1", Update{Owner: &owner, Status: DeclaredFixed}, "ana", t0); err != nil || a.Status != DeclaredFixed || a.Owner != owner {
		t.Fatalf("%+v %v", a, err)
	}
	if _, err := b.Apply(ctx, "h1", Update{Status: Fixed}, "ana", t0); err == nil {
		t.Fatal("fixed by hand")
	}
	// An incomplete or older evaluation proves nothing.
	day1 := t0.Add(24 * time.Hour)
	if res, _ := b.Sync(ctx, []finding.Set{set(day1, false, f("m1", finding.Medium))}, day1); res.Verified != 0 {
		t.Fatalf("incomplete set verified: %+v", res)
	}
	if res, _ := b.Sync(ctx, []finding.Set{set(t0.Add(-time.Hour), true)}, day1); res.Verified != 0 {
		t.Fatalf("older set verified: %+v", res)
	}
	// A later complete evaluation without h1 and l1: both proven fixed.
	res, _ = b.Sync(ctx, []finding.Set{set(day1, true, f("m1", finding.Medium))}, day1)
	if res.Verified != 2 {
		t.Fatalf("%+v", res)
	}
	if h, _ := b.Get("h1"); h.Status != Fixed || h.Closed.IsZero() {
		t.Fatalf("%+v", h)
	}
	// Seen again: reopened, with a new due date.
	day9 := t0.Add(9 * 24 * time.Hour)
	if res, _ := b.Sync(ctx, []finding.Set{set(day9, true, f("h1", finding.High), f("m1", finding.Medium))}, day9); res.Reopened != 1 {
		t.Fatalf("%+v", res)
	}
	if h, _ := b.Get("h1"); h.Status != Todo || !h.Due.Equal(day9.AddDate(0, 0, 7)) {
		t.Fatalf("%+v", h)
	}
	// Accepting a risk needs a justification and a review date.
	if _, err := b.Apply(ctx, "m1", Update{Status: Accepted}, "dir", day9); err == nil {
		t.Fatal("accepted without justification")
	}
	review := day9.AddDate(0, 6, 0)
	if _, err := b.Apply(ctx, "m1", Update{Status: Accepted, Justification: "Serveur isolé, retiré en mars", ReviewAt: &review}, "dir", day9); err != nil {
		t.Fatal(err)
	}
	in := b.Indicators(day9)
	if in.Open != 1 || in.Accepted != 1 || in.Fixed != 1 || in.Overdue != 0 || in.MeanDaysToFix != 1 {
		t.Fatalf("%+v", in)
	}
	// At the review date the risk comes back to todo.
	if res, _ := b.Sync(ctx, nil, review.Add(time.Hour)); res.Reviewed != 1 {
		t.Fatalf("%+v", res)
	}
	if m, _ := b.Get("m1"); m.Status != Todo {
		t.Fatalf("%+v", m)
	}
	if in := b.Indicators(review.Add(time.Hour)); in.Overdue != 1 {
		t.Fatalf("h1 should be overdue: %+v", in)
	}
	// The book survives a restart.
	b2, err := Open(path, Policy{}, j.j)
	if err != nil || len(b2.List()) != 3 {
		t.Fatalf("%v", err)
	}
	// Without the ledger, nothing changes.
	j.refuse = true
	if _, err := b2.Apply(ctx, "l1", Update{Owner: &owner}, "ana", day9); err == nil {
		t.Fatal("change without the ledger")
	}
	if res, err := b2.Sync(ctx, []finding.Set{set(day9, true, f("n1", finding.High))}, day9); err == nil || res.Created != 0 {
		t.Fatal("sync without the ledger")
	}
}

func TestRemindersOncePerStage(t *testing.T) {
	b, _ := open(t, &jl{})
	_, _ = b.Sync(ctx, []finding.Set{set(t0, true, f("h1", finding.High))}, t0)
	if r, _ := b.Reminders(ctx, t0.AddDate(0, 0, 3)); len(r) != 0 {
		t.Fatalf("too early: %+v", r)
	}
	r, _ := b.Reminders(ctx, t0.AddDate(0, 0, 5))
	if len(r) != 1 || r[0].Stage != "soon" {
		t.Fatalf("%+v", r)
	}
	if r, _ := b.Reminders(ctx, t0.AddDate(0, 0, 6)); len(r) != 0 {
		t.Fatalf("twice: %+v", r)
	}
	if r, _ := b.Reminders(ctx, t0.AddDate(0, 0, 8)); len(r) != 1 || r[0].Stage != "late" {
		t.Fatalf("%+v", r)
	}
	if err := (Policy{HighDays: -1}).Check(); err == nil {
		t.Fatal("negative delay accepted")
	}
}

// fakeTool is an httptest server speaking just enough of each API.
func fakeTool(t *testing.T) (*httptest.Server, *sync.Map) {
	state := &sync.Map{} // key -> resolved
	mux := http.NewServeMux()
	mux.HandleFunc("GET /glpi/initSession", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("App-Token") != "app" || r.Header.Get("Authorization") != "user_token usr" {
			w.WriteHeader(401)
			return
		}
		_, _ = w.Write([]byte(`{"session_token":"s1"}`))
	})
	mux.HandleFunc("GET /glpi/killSession", func(w http.ResponseWriter, r *http.Request) {})
	mux.HandleFunc("POST /glpi/Ticket", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Session-Token") != "s1" {
			w.WriteHeader(401)
			return
		}
		state.Store("42", false)
		_, _ = w.Write([]byte(`{"id":42}`))
	})
	mux.HandleFunc("GET /glpi/Ticket/42", func(w http.ResponseWriter, r *http.Request) {
		v, _ := state.Load("42")
		if v == true {
			_, _ = w.Write([]byte(`{"status":5}`))
			return
		}
		_, _ = w.Write([]byte(`{"status":2}`))
	})
	mux.HandleFunc("POST /glpi/Ticket/42/ITILFollowup", func(w http.ResponseWriter, r *http.Request) {})
	mux.HandleFunc("PUT /glpi/Ticket/42", func(w http.ResponseWriter, r *http.Request) { state.Store("solved-by-ghost", true) })
	mux.HandleFunc("POST /jira/rest/api/2/issue", func(w http.ResponseWriter, r *http.Request) {
		if u, p, ok := r.BasicAuth(); !ok || u != "a@b.example" || p != "tok" {
			w.WriteHeader(401)
			return
		}
		_, _ = w.Write([]byte(`{"key":"SEC-7"}`))
	})
	mux.HandleFunc("GET /jira/rest/api/2/issue/SEC-7", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"fields":{"status":{"name":"Terminé","statusCategory":{"key":"done"}}}}`))
	})
	mux.HandleFunc("POST /snow/api/now/table/incident", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"result":{"sys_id":"abc","number":"INC1"}}`))
	})
	mux.HandleFunc("GET /snow/api/now/table/incident/abc", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"result":{"state":"2"}}`))
	})
	mux.HandleFunc("POST /hook", func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.Header.Get("X-Ghost-Signature"), "sha256=") {
			w.WriteHeader(401)
			return
		}
		_, _ = w.Write([]byte(`{"key":"T-1"}`))
	})
	mux.HandleFunc("GET /hook/T-1", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"resolved":false,"status":"open"}`))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, state
}

func TestTicketsBothWays(t *testing.T) {
	srv, state := fakeTool(t)
	g, err := NewGLPI(srv.URL+"/glpi", "app", "usr")
	if err != nil {
		t.Fatal(err)
	}
	j := &jl{}
	b, _ := open(t, j)
	_, _ = b.Sync(ctx, []finding.Set{set(t0, true, f("h1", finding.High))}, t0)
	if c, _, _, err := b.SyncTickets(ctx, g, t0); err != nil || c != 1 {
		t.Fatalf("%d %v", c, err)
	}
	if a, _ := b.Get("h1"); a.Ticket == nil || a.Ticket.Key != "42" {
		t.Fatalf("%+v", a.Ticket)
	}
	// Solved in GLPI: declared fixed, not fixed.
	state.Store("42", true)
	if _, d, _, err := b.SyncTickets(ctx, g, t0); err != nil || d != 1 {
		t.Fatalf("%d %v", d, err)
	}
	if a, _ := b.Get("h1"); a.Status != DeclaredFixed {
		t.Fatalf("%+v", a)
	}
	// Proven by GHOST: the ticket is solved, with a note.
	_, _ = b.Sync(ctx, []finding.Set{set(t0.Add(time.Hour), true)}, t0.Add(time.Hour))
	if _, _, s, err := b.SyncTickets(ctx, g, t0); err != nil || s != 1 {
		t.Fatalf("%d %v", s, err)
	}
	if v, _ := state.Load("solved-by-ghost"); v != true {
		t.Fatal("ticket not solved in GLPI")
	}
	if _, _, s, _ := b.SyncTickets(ctx, g, t0); s != 0 {
		t.Fatal("solved twice")
	}
	if !strings.Contains(strings.Join(j.kinds, ","), "remediation.ticket") {
		t.Fatalf("%v", j.kinds)
	}

	// Jira, ServiceNow, webhook: create and read the status.
	jira, _ := NewJira(srv.URL+"/jira", "SEC", "a@b.example", "tok")
	snow, _ := NewServiceNow(srv.URL+"/snow", "u", "p")
	hook, _ := NewWebhook(srv.URL+"/hook", strings.Repeat("s", 32), func() time.Time { return t0 })
	a := Action{ID: "x", Title: "t", Target: "host:lnx", Severity: finding.High, Due: t0}
	for _, ts := range []TicketSystem{jira, snow, hook} {
		tk, err := ts.Create(ctx, a)
		if err != nil || tk.Key == "" {
			t.Fatalf("%s: %+v %v", ts.Name(), tk, err)
		}
		done, name, err := ts.Resolved(ctx, tk)
		if err != nil || name == "" || done != (ts.Name() == "jira") {
			t.Fatalf("%s: %v %q %v", ts.Name(), done, name, err)
		}
	}
	// Wrong credentials: an error without the secret.
	bad, _ := NewJira(srv.URL+"/jira", "SEC", "a@b.example", "wrong-secret")
	if _, err := bad.Create(ctx, a); err == nil || strings.Contains(err.Error(), "wrong-secret") {
		t.Fatalf("%v", err)
	}
}

func TestTicketsFromEnv(t *testing.T) {
	env := map[string]string{}
	get := func(k string) string { return env[k] }
	if ts, err := TicketsFromEnv(get, nil); ts != nil || err != nil {
		t.Fatal("none configured")
	}
	for name, e := range map[string]map[string]string{
		"url only":  {EnvTicketURL: "https://glpi.example/apirest.php"},
		"unknown":   {EnvTicketSystem: "redmine", EnvTicketURL: "https://x.example"},
		"http":      {EnvTicketSystem: "glpi", EnvTicketURL: "http://glpi.example", EnvGLPIApp: "a", EnvGLPIUser: "u"},
		"no tokens": {EnvTicketSystem: "glpi", EnvTicketURL: "https://glpi.example"},
		"short key": {EnvTicketSystem: "webhook", EnvTicketURL: "https://hook.example", EnvTicketToken: "short"},
	} {
		env = e
		if _, err := TicketsFromEnv(get, nil); err == nil {
			t.Errorf("%s accepted", name)
		} else if strings.Contains(err.Error(), "short") && name == "short key" && strings.Contains(err.Error(), `"short"`) {
			t.Errorf("secret in error")
		}
	}
	env = map[string]string{EnvTicketSystem: "jira", EnvTicketURL: "https://acme.atlassian.net", EnvJiraProject: "SEC", EnvTicketUser: "a@b.example", EnvTicketToken: "t"}
	if ts, err := TicketsFromEnv(get, nil); err != nil || ts.Name() != "jira" {
		t.Fatalf("%v", err)
	}
	_ = json.Valid
}
