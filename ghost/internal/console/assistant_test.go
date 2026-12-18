// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package console

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
	"github.com/SamGhosted/SENTINEL/ghost/internal/report"
)

type fakeRunner struct {
	mu    sync.Mutex
	calls [][]string
}

func (f *fakeRunner) Run(_ context.Context, prog string, args []string, dir string) ([]byte, []byte, int, error) {
	f.mu.Lock()
	f.calls = append(f.calls, append([]string{prog}, args...))
	f.mu.Unlock()
	for i, a := range args {
		if a == "-out" && strings.HasSuffix(args[i+1], "assess.json") {
			fd, _ := finding.New(finding.Draft{Engine: "netmap", Technique: "network-map", Target: "host:10.66.0.20", Rule: "NETMAP-OPEN-PORT", Title: "Port 21 ouvert",
				Key: "21", Severity: finding.Medium, Confidence: finding.Confirmed, EvidenceOf: finding.Evidence{Ref: finding.Ref(strings.Repeat("a", 64), "/x"), SHA256: strings.Repeat("b", 64)},
				ObservedAt: "2026-11-28T10:00:00Z"})
			rep, _ := report.Build(report.Options{Title: "Évaluation", Findings: []finding.Finding{fd}})
			b, _ := rep.Marshal()
			os.WriteFile(args[i+1], b, 0o600)
		}
	}
	return []byte("ok\n"), nil, 0, nil
}

// TestAssistantLabScenario: the lab path, from the console, without a
// command typed: networks confirmed, discovery launched and its result
// imported, an agent created with its install command.
func TestAssistantLabScenario(t *testing.T) {
	w, err := OpenWorkspace(t.TempDir(), "Labo")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { w.Close() })
	pw, uri, _ := w.Accounts.Create("sam", RoleAdmin)
	rpw, ruri, _ := w.Accounts.Create("lea", RoleReader)
	fr := &fakeRunner{}
	h := New(Config{Workspace: w, Assistant: AssistantConfig{Runner: fr, GhostdData: t.TempDir()}})
	admin := login(t, h, "sam", credOf(pw, uri))
	reader := login(t, h, "lea", credOf(rpw, ruri))

	// Discovery before the networks are confirmed: refused.
	if r := admin.do("POST", "/api/actions/assess", map[string]string{"range": "10.66.0.0/24", "confirm": "oui"}); r.Code != 400 || !strings.Contains(r.Body.String(), "confirmer d'abord") {
		t.Fatalf("assess without networks: %d %s", r.Code, r.Body)
	}
	if r := reader.do("POST", "/api/assistant/networks", map[string]any{"Ranges": []string{"10.66.0.0/24"}, "Confirm": true}); r.Code != 403 {
		t.Fatalf("reader confirmed networks: %d", r.Code)
	}
	if r := admin.do("POST", "/api/assistant/networks", map[string]any{"Ranges": []string{"10.66.0.0/24"}}); r.Code != 400 {
		t.Fatalf("no confirmation: %d", r.Code)
	}
	if r := admin.do("POST", "/api/assistant/networks", map[string]any{"Ranges": []string{"10.66.0.0/24"}, "Confirm": true}); r.Code != 200 {
		t.Fatalf("networks: %d %s", r.Code, r.Body)
	}
	// Outside the confirmed networks, or an option smuggled in a value: refused.
	if r := admin.do("POST", "/api/actions/assess", map[string]string{"range": "10.67.0.0/24", "confirm": "oui"}); r.Code != 400 {
		t.Fatalf("outside networks: %d", r.Code)
	}
	if r := admin.do("POST", "/api/actions/trust.ca.init", map[string]string{"org": "Labo", "domains": "-out", "ranges": "10.66.0.0/24"}); r.Code != 400 {
		t.Fatalf("option injection: %d", r.Code)
	}
	if r := admin.do("POST", "/api/actions/assess", map[string]string{"range": "10.66.0.20/32", "confirm": "non"}); r.Code != 400 {
		t.Fatalf("no ownership confirmation: %d", r.Code)
	}
	if r := reader.do("POST", "/api/actions/assess", map[string]string{"range": "10.66.0.20/32", "confirm": "oui"}); r.Code != 403 {
		t.Fatalf("reader ran an assessment: %d", r.Code)
	}
	r := admin.do("POST", "/api/actions/assess", map[string]string{"range": "10.66.0.20/32", "ports": "infra", "confirm": "oui"})
	if r.Code != 200 {
		t.Fatalf("assess: %d %s", r.Code, r.Body)
	}
	var job Job
	for i := 0; i < 100; i++ {
		var js []Job
		json.Unmarshal(admin.do("GET", "/api/jobs", nil).Body.Bytes(), &js)
		if len(js) == 1 && js[0].State != "en cours" {
			job = js[0]
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if job.State != "réussi" || !strings.Contains(job.Imported, "netmap") {
		t.Fatalf("job %+v", job)
	}
	call := strings.Join(fr.calls[0], " ")
	if !strings.HasPrefix(call, "ghostd assess -i-own-this-network -operator sam -range 10.66.0.20/32") {
		t.Fatalf("call %q", call)
	}
	if len(w.Sets()) != 1 {
		t.Fatal("assessment not imported")
	}
	t.Setenv("GHOST_APICU_BINARY", os.Args[0])
	// The agent: token and install command.
	r = admin.do("POST", "/api/actions/agent.install", map[string]string{"id": "web-labo", "upstream": "http://127.0.0.1:8080", "hub": "https://192.168.48.129:8443"})
	var ag map[string]string
	json.Unmarshal(r.Body.Bytes(), &ag)
	if r.Code != 200 || ag["token"] == "" || !strings.Contains(ag["install"], "ghost-apicu -config") {
		t.Fatalf("agent: %d %s", r.Code, r.Body)
	}
	// The assistants show progress.
	var as struct{ Assistants []Assistant }
	json.Unmarshal(admin.do("GET", "/api/assistant", nil).Body.Bytes(), &as)
	first := as.Assistants[0]
	if !first.Steps[0].Done || !first.Steps[3].Done || !first.Steps[4].Done || first.Steps[1].Done || !strings.Contains(first.Next, "autorité") {
		t.Fatalf("%+v", first)
	}
	if len(as.Assistants) != 5 {
		t.Fatal("objective assistants")
	}
	// Everything journaled.
	b, _ := os.ReadDir(filepath.Join(w.Dir, "ledger"))
	if len(b) == 0 {
		t.Fatal("no ledger")
	}
	if p := admin.do("GET", "/assistant/", nil); p.Code != 200 || !strings.Contains(p.Body.String(), "assistants") {
		t.Fatalf("page: %d", p.Code)
	}
}

func credOf(pw, uri string) [2]string {
	i := strings.Index(uri, "secret=")
	sec := uri[i+7:]
	if j := strings.IndexByte(sec, '&'); j >= 0 {
		sec = sec[:j]
	}
	return [2]string{pw, sec}
}

// secretRunner records whether the secret file existed during the run.
type secretRunner struct {
	fakeRunner
	sawSecret string
}

func (f *secretRunner) Run(ctx context.Context, prog string, args []string, dir string) ([]byte, []byte, int, error) {
	for i, a := range args {
		if a == "-secret-file" {
			b, _ := os.ReadFile(args[i+1])
			f.mu.Lock()
			f.sawSecret = string(b)
			f.mu.Unlock()
		}
	}
	return f.fakeRunner.Run(ctx, prog, args, dir)
}

// TestVaultCollectListenActions: credentials, collection and passive
// listening from the console; the secret reaches ghostd, is never journaled
// and is not kept.
func TestVaultCollectListenActions(t *testing.T) {
	dir := t.TempDir()
	w, err := OpenWorkspace(dir, "Labo")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { w.Close() })
	pw, uri, _ := w.Accounts.Create("sam", RoleAdmin)
	fr := &secretRunner{}
	h := New(Config{Workspace: w, Assistant: AssistantConfig{Runner: fr, GhostdData: t.TempDir()}})
	admin := login(t, h, "sam", credOf(pw, uri))
	r := admin.do("POST", "/api/actions/vault.add", map[string]string{"id": "sw", "kind": "snmpv3", "scope": "10.0.0.0/24", "user": "ghostro", "secret": "Auth-Key1:Priv-Key1"})
	if r.Code != 200 {
		t.Fatalf("vault.add: %d %s", r.Code, r.Body)
	}
	saw := func() string { fr.mu.Lock(); defer fr.mu.Unlock(); return fr.sawSecret }
	for i := 0; i < 100 && saw() == ""; i++ {
		time.Sleep(20 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)
	if saw() != "Auth-Key1:Priv-Key1" {
		t.Fatalf("secret not handed over: %q", saw())
	}
	leaked := false
	_ = filepath.Walk(dir, func(p string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() {
			if b, _ := os.ReadFile(p); strings.Contains(string(b), "Priv-Key1") {
				leaked = true
				t.Logf("secret found in %s", p)
			}
		}
		return nil
	})
	if leaked {
		t.Fatal("the secret was kept or journaled by the console")
	}
	if r := admin.do("POST", "/api/actions/listen.run", map[string]string{"iface": "eth0;rm", "duration": "5m"}); r.Code != 400 {
		t.Fatalf("bad interface accepted: %d", r.Code)
	}
	if r := admin.do("POST", "/api/actions/listen.run", map[string]string{"iface": "eth0", "duration": "5m"}); r.Code != 200 && (canCapture() || r.Code != 400) {
		t.Fatalf("listen: %d %s", r.Code, r.Body)
	}
	if r := admin.do("POST", "/api/actions/collect.run", map[string]string{}); r.Code != 200 {
		t.Fatalf("collect: %d %s", r.Code, r.Body)
	}
	time.Sleep(100 * time.Millisecond)
	fr.mu.Lock()
	defer fr.mu.Unlock()
	all := ""
	for _, c := range fr.calls {
		all += strings.Join(c, " ") + "\n"
	}
	wants := []string{"ghostd vault add", "-kind snmpv3", "ghostd collect", "-once"}
	if canCapture() {
		wants = append(wants, "ghostd listen", "-iface eth0")
	}
	for _, want := range wants {
		if !strings.Contains(all, want) {
			t.Fatalf("missing %q in\n%s", want, all)
		}
	}
}
