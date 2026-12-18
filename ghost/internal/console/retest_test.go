// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package console

import (
	"bufio"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/ctl"
	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
	"github.com/SamGhosted/SENTINEL/ghost/internal/remediation"
)

// retestDaemon executes every request and returns a findings set: with the
// weakness while fixed is false, without it once the client has fixed it.
type retestDaemon struct {
	mu       sync.Mutex
	fixed    bool
	submits  []ctl.RequestJSON
	executed int
}

func (d *retestDaemon) set(t *testing.T, req ctl.RequestJSON) *finding.Set {
	t.Helper()
	src := finding.Source{Engine: req.Engine, Technique: req.Technique, Targets: req.Targets, Basis: strings.Repeat("ab", 32)}
	var fs []finding.Finding
	d.mu.Lock()
	fixed := d.fixed
	d.mu.Unlock()
	if !fixed {
		f, err := finding.New(finding.Draft{Engine: req.Engine, Technique: req.Technique, Target: req.Targets[0], Rule: "web.admin-exposed",
			Title: "Page d'administration exposée", Severity: finding.High, Confidence: finding.Confirmed, Key: "/admin",
			EvidenceOf: finding.Evidence{Ref: "sha256:" + strings.Repeat("cd", 32) + "#/checks/0", SHA256: strings.Repeat("ef", 32)},
			ObservedAt: time.Now().UTC().Format(time.RFC3339)})
		if err != nil {
			t.Fatal(err)
		}
		fs = append(fs, f)
	}
	s, err := finding.NewSet(src, finding.Batch{Findings: fs, Complete: true})
	if err != nil {
		t.Fatal(err)
	}
	return &s
}

func startRetestDaemon(t *testing.T) (string, *retestDaemon) {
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
	d := &retestDaemon{}
	n := 0
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			line, _ := bufio.NewReader(c).ReadBytes('\n')
			var env ctl.Envelope
			_ = json.Unmarshal(line, &env)
			var data any
			if env.Op == ctl.OpSubmit {
				var r ctl.RequestJSON
				_ = json.Unmarshal(env.Data, &r)
				n++
				r.ID = "REQ-" + string(rune('0'+n))
				d.mu.Lock()
				d.submits = append(d.submits, r)
				d.executed++
				d.mu.Unlock()
				data = ctl.SubmitResult{Status: "executed", Request: r, Result: &ctl.ResultJSON{Summary: "ok", Findings: d.set(t, r)}}
			}
			b, _ := json.Marshal(data)
			out, _ := json.Marshal(ctl.Response{OK: true, Data: b})
			_, _ = c.Write(append(out, '\n'))
			_ = c.Close()
		}
	}()
	return sock, d
}

// TestRetestProvesACorrection: an evaluation run from the console keeps its
// findings; the weakness becomes an action; once declared fixed, "retest"
// replays the same request under the analyst's identity, and the new result
// proves the correction (B47).
func TestRetestProvesACorrection(t *testing.T) {
	sock, d := startRetestDaemon(t)
	ws, h, users := redSetup(t, sock)
	sam := login(t, h, "sam", users["sam"])
	req := map[string]any{"mandate": "MND-1", "engine": "webcheck", "technique": "web-exposure-check", "targets": []string{"shop.example.fr"},
		"level": "L3", "justification": "contrôle des pages exposées", "params": map[string]string{"ports": "443", "paths": "/admin", "campaign": "c-1"}}
	if w := sam.do("POST", "/api/red/submit", req); w.Code != 200 {
		t.Fatalf("submit: %d %s", w.Code, w.Body)
	}
	// The findings of the execution were kept: the weakness is an action.
	var list struct{ Actions []remediation.Action }
	w := sam.do("GET", "/api/remediation", nil)
	_ = json.Unmarshal(w.Body.Bytes(), &list)
	if len(list.Actions) != 1 || list.Actions[0].Status != remediation.Todo {
		t.Fatalf("finding not kept as an action: %s", w.Body)
	}
	id := list.Actions[0].ID
	// No retest of a verified or unknown action; a reader cannot ask one.
	if w := sam.do("POST", "/api/remediation/nope/retest", nil); w.Code != 404 {
		t.Fatalf("unknown action: %d", w.Code)
	}
	// The client fixes; the analyst declares it, then asks for the retest.
	if w := sam.do("POST", "/api/remediation/"+id, map[string]any{"status": "declared_fixed"}); w.Code != 200 {
		t.Fatalf("declare: %d %s", w.Code, w.Body)
	}
	d.mu.Lock()
	d.fixed = true
	d.mu.Unlock()
	if w := sam.do("POST", "/api/remediation/"+id+"/retest", nil); w.Code != 200 {
		t.Fatalf("retest: %d %s", w.Code, w.Body)
	}
	d.mu.Lock()
	replay := d.submits[len(d.submits)-1]
	d.mu.Unlock()
	if len(d.submits) != 2 || replay.Mandate != "MND-1" || replay.Engine != "webcheck" || replay.Params["paths"] != "/admin" ||
		replay.As != "" && replay.As != "sam" || !strings.Contains(replay.Justification, "Nouveau test") {
		t.Fatalf("replay: %+v", replay)
	}
	a, _ := func() (remediation.Action, bool) { b, _ := ws.Remediation(); return b.Get(id) }()
	if a.Status != remediation.Fixed {
		t.Fatalf("correction not proven by the retest: %s", a.Status)
	}
	found := false
	for _, c := range a.History {
		found = found || c.What == "retest"
	}
	if !found {
		t.Fatalf("retest not in the history: %+v", a.History)
	}
}
