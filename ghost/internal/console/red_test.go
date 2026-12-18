// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package console

import (
	"bufio"
	"encoding/json"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/SamGhosted/SENTINEL/ghost/internal/ctl"
)

// fakeDaemon answers the ctl protocol on a unix socket and records what it
// was asked (operation and claimed identity).
type fakeDaemon struct {
	mu   sync.Mutex
	seen []ctl.Envelope
}

func (f *fakeDaemon) calls() []ctl.Envelope {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]ctl.Envelope(nil), f.seen...)
}

func startFakeDaemon(t *testing.T) (string, *fakeDaemon) {
	t.Helper()
	dir, err := os.MkdirTemp("", "gd")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "s")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	f := &fakeDaemon{}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				line, err := bufio.NewReader(c).ReadBytes('\n')
				if err != nil {
					return
				}
				var env ctl.Envelope
				_ = json.Unmarshal(line, &env)
				f.mu.Lock()
				f.seen = append(f.seen, env)
				f.mu.Unlock()
				var data any
				ok := true
				msg := ""
				switch env.Op {
				case ctl.OpMandateList:
					data = []ctl.MandateInfo{{ID: "MND-1", OrgID: "acme", MaxLevel: "L3", Active: true}}
				case ctl.OpSubmit:
					var r ctl.RequestJSON
					_ = json.Unmarshal(env.Data, &r)
					r.ID = "REQ-1"
					data = ctl.SubmitResult{Status: "awaiting_approval", Request: r,
						Approval: &ctl.ApprovalJSON{RequiredTotal: 2, Granted: 0, Technique: r.Technique}}
				case ctl.OpApprove:
					data = ctl.ApprovalJSON{RequiredTotal: 2, Granted: 2, Satisfied: true, ApprovedBy: []string{env.As}}
				case ctl.OpRefuse:
					data = ctl.ApprovalJSON{Refused: true}
				case ctl.OpBlueIncidents:
					data = []map[string]any{{"id": "inc-1", "alerts": []string{"a1", "a2"}}}
				case ctl.OpBlueCaseShow, ctl.OpBlueCaseAssign, ctl.OpBlueCasePriority, ctl.OpBlueCaseTask, ctl.OpBlueCaseSLA:
					data = map[string]any{"op": env.Op, "as": env.As}
				case ctl.OpKill:
					data = map[string]string{"stopped": "mandate"}
				default:
					ok, msg = false, "unexpected op "+env.Op
				}
				b, _ := json.Marshal(data)
				out, _ := json.Marshal(ctl.Response{OK: ok, Error: msg, Data: b})
				_, _ = c.Write(append(out, '\n'))
			}(c)
		}
	}()
	return sock, f
}

func redSetup(t *testing.T, sock string) (*Workspace, http.Handler, map[string][2]string) {
	t.Helper()
	w, err := OpenWorkspace(t.TempDir(), "Exemple SARL")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { w.Close() })
	users := map[string][2]string{}
	for name, role := range map[string]string{"sam": RoleAdmin, "lea": RoleReader} {
		pw, uri, err := w.Accounts.Create(name, role)
		if err != nil {
			t.Fatal(err)
		}
		u, _ := url.Parse(uri)
		users[name] = [2]string{pw, u.Query().Get("secret")}
	}
	return w, New(Config{Workspace: w, DaemonSock: sock}), users
}

func TestRedRelaysUnderTheUserIdentity(t *testing.T) {
	sock, fd := startFakeDaemon(t)
	ws, h, users := redSetup(t, sock)
	sam := login(t, h, "sam", users["sam"])
	lea := login(t, h, "lea", users["lea"])

	if w := sam.do("GET", "/api/red/mandates", nil); w.Code != 200 || !strings.Contains(w.Body.String(), "MND-1") {
		t.Fatalf("mandates: %d %s", w.Code, w.Body)
	}

	req := map[string]any{"mandate": "MND-1", "engine": "webcheck", "technique": "sqltime", "targets": []string{"a-web"},
		"level": "L3", "justification": "preuve sans dommage", "as": "someone-else"}
	if w := lea.do("POST", "/api/red/submit", req); w.Code != http.StatusForbidden {
		t.Fatalf("a reader must not submit: %d", w.Code)
	}
	w := sam.do("POST", "/api/red/submit", req)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "awaiting_approval") {
		t.Fatalf("submit: %d %s", w.Code, w.Body)
	}
	// The requester is the signed-in user, whatever the body claims.
	var last ctl.Envelope
	for _, c := range fd.calls() {
		if c.Op == ctl.OpSubmit {
			last = c
		}
	}
	var sent ctl.RequestJSON
	_ = json.Unmarshal(last.Data, &sent)
	if last.As != "sam" || sent.As != "sam" {
		t.Fatalf("identity not forced: envelope %q request %q", last.As, sent.As)
	}

	// The request is kept for the approvals queue.
	if w := lea.do("GET", "/api/red/requests", nil); !strings.Contains(w.Body.String(), "REQ-1") || !strings.Contains(w.Body.String(), "awaiting_approval") {
		t.Fatalf("requests: %s", w.Body)
	}
	if w := sam.do("POST", "/api/red/approval", map[string]string{"id": "REQ-1", "action": "refuse"}); w.Code != 400 {
		t.Fatalf("an unexplained refusal must be rejected: %d", w.Code)
	}
	// L3 request in this test: approved by name. An L4+ one needs a signature (below).
	if w := sam.do("POST", "/api/red/approval", map[string]string{"id": "REQ-1", "action": "approve"}); w.Code != 200 || !strings.Contains(w.Body.String(), `"status":"approved"`) {
		t.Fatalf("approve: %d %s", w.Code, w.Body)
	}
	if w := sam.do("POST", "/api/red/approval", map[string]string{"id": "nope", "action": "approve"}); w.Code != 404 {
		t.Fatalf("unknown request: %d", w.Code)
	}

	if w := sam.do("POST", "/api/red/kill", map[string]string{"scope": "mandate", "id": "MND-1"}); w.Code != 200 {
		t.Fatalf("kill: %d %s", w.Code, w.Body)
	}
	if w := sam.do("POST", "/api/red/kill", map[string]string{"scope": "everything"}); w.Code != 400 {
		t.Fatalf("bad kill scope accepted: %d", w.Code)
	}

	// Every action was journaled by the console before being relayed.
	j := sam.do("GET", "/api/journal", nil).Body.String()
	for _, k := range []string{"red.submit", "red.approval.approve", "red.kill"} {
		if !strings.Contains(j, k) {
			t.Fatalf("journal misses %s", k)
		}
	}
	_ = ws
}

func TestRedWithoutDaemon(t *testing.T) {
	_, h, users := redSetup(t, "")
	sam := login(t, h, "sam", users["sam"])
	if w := sam.do("POST", "/api/red/kill", map[string]string{"scope": "instance"}); w.Code == 200 || !strings.Contains(w.Body.String(), "non relié") {
		t.Fatalf("kill without daemon: %d %s", w.Code, w.Body)
	}
	if w := sam.do("GET", "/api/red/requests", nil); w.Code != 200 || !strings.Contains(w.Body.String(), `"requests":[]`) {
		t.Fatalf("empty requests: %d %s", w.Code, w.Body)
	}
}

// An L4+ approval through the console must carry an offline signature, even
// when ghostd itself would accept a name-only approval.
func TestRedHighLevelApprovalNeedsSignature(t *testing.T) {
	sock, fd := startFakeDaemon(t)
	_, h, users := redSetup(t, sock)
	sam := login(t, h, "sam", users["sam"])
	req := map[string]any{"mandate": "MND-1", "engine": "webcheck", "technique": "sqltime", "targets": []string{"a-pre"},
		"level": "L5", "justification": "preuve en préproduction"}
	if w := sam.do("POST", "/api/red/submit", req); w.Code != 200 {
		t.Fatalf("submit: %d %s", w.Code, w.Body)
	}
	before := len(fd.calls())
	if w := sam.do("POST", "/api/red/approval", map[string]string{"id": "REQ-1", "action": "approve"}); w.Code != 400 || !strings.Contains(w.Body.String(), "signée") {
		t.Fatalf("unsigned L5 approval accepted: %d %s", w.Code, w.Body)
	}
	if len(fd.calls()) != before {
		t.Fatal("an unsigned L5 approval reached ghostd")
	}
	if w := sam.do("POST", "/api/red/approval", map[string]string{"id": "REQ-1", "action": "approve", "key_id": "k1", "signature": "c2ln"}); w.Code != 200 {
		t.Fatalf("signed approval: %d %s", w.Code, w.Body)
	}
}

// An approved request runs when its requester submits it again, unchanged.
func TestRedExecuteByRequesterOnly(t *testing.T) {
	sock, fd := startFakeDaemon(t)
	ws, h, users := redSetup(t, sock)
	sam := login(t, h, "sam", users["sam"])
	req := map[string]any{"mandate": "MND-1", "engine": "passive", "technique": "dns-records", "targets": []string{"app.example"},
		"level": "L3", "justification": "contrôle prévu", "params": map[string]string{"campaign": "c-1"}}
	if w := sam.do("POST", "/api/red/submit", req); w.Code != 200 {
		t.Fatalf("submit: %d %s", w.Code, w.Body)
	}
	if w := sam.do("POST", "/api/red/execute", map[string]string{"id": "nope"}); w.Code != 404 {
		t.Fatalf("unknown request: %d", w.Code)
	}
	// Another console user cannot run sam's request.
	pw, uri, err := ws.Accounts.Create("bob", RoleAnalyst)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(uri)
	bob := login(t, h, "bob", [2]string{pw, u.Query().Get("secret")})
	if w := bob.do("POST", "/api/red/execute", map[string]string{"id": "REQ-1"}); w.Code != 403 {
		t.Fatalf("someone else ran the request: %d %s", w.Code, w.Body)
	}
	n := len(fd.calls())
	if w := sam.do("POST", "/api/red/execute", map[string]string{"id": "REQ-1"}); w.Code != 200 {
		t.Fatalf("execute: %d %s", w.Code, w.Body)
	}
	// The exact recorded request went back to ghostd.
	last := fd.calls()[len(fd.calls())-1]
	var sent ctl.RequestJSON
	_ = json.Unmarshal(last.Data, &sent)
	if len(fd.calls()) != n+1 || last.Op != ctl.OpSubmit || sent.ID != "REQ-1" || sent.Params["campaign"] != "c-1" {
		t.Fatalf("resubmission: %+v %+v", last, sent)
	}
}
