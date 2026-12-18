// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package notify

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/detect"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
)

var t0 = time.Date(2026, 11, 6, 9, 0, 0, 0, time.UTC)

func now() time.Time { return t0 }

type ledger struct {
	mu      sync.Mutex
	entries []map[string]string
}

func (l *ledger) fn(_ context.Context, kind, _, _ string, d map[string]string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	d["kind"] = kind
	l.entries = append(l.entries, d)
	return nil
}

func (l *ledger) n() int { l.mu.Lock(); defer l.mu.Unlock(); return len(l.entries) }

func alert(id string, sev detect.Severity, org string) detect.Alert {
	return detect.Alert{ID: id, Rule: "auth.failures.source", Title: "Repeated failures", Severity: sev, Org: org, Count: 20,
		Attack: []string{"T1110"}, Entity: monitor.Key{Org: org, Kind: monitor.EntitySrcIP, Value: "203.0.113.9"}, FirstSeen: t0, LastSeen: t0}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("timed out")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// Routes choose the alerts; the entity is sent only where asked; Emit
// never blocks.
func TestRoutesAndContent(t *testing.T) {
	sim, pager := &Simulated{}, &Simulated{}
	n, err := New(Config{Journal: (&ledger{}).fn, Channels: map[string]Channel{"simulated": sim, "pager": pager},
		Routes: []Route{
			{Channel: "simulated"}, // default: medium and above, without entity
			{Channel: "pager", MinSeverity: "high", Orgs: []string{"acme"}, IncludeEntity: true},
		}})
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	for _, a := range []detect.Alert{alert("a1", detect.SevLow, "acme"), alert("a2", detect.SevMedium, "acme"),
		alert("a3", detect.SevHigh, "acme"), alert("a4", detect.SevCritical, "other")} {
		if err := n.Emit(context.Background(), a); err != nil {
			t.Fatal(err)
		}
	}
	waitFor(t, func() bool { return len(sim.Messages()) == 3 && len(pager.Messages()) == 1 })
	for _, m := range sim.Messages() {
		if m.Entity != nil {
			t.Fatal("entity sent without include_entity")
		}
	}
	if p := pager.Messages()[0]; p.Alert != "a3" || p.Entity == nil || p.Entity.Value != "203.0.113.9" {
		t.Fatalf("%+v", p)
	}
}

// A failing channel is retried with backoff, then given up, counted and
// journaled (without content); a full queue drops and counts; Emit stays
// immediate.
func TestDegradation(t *testing.T) {
	l := &ledger{}
	sim := &Simulated{}
	sim.Fail(errors.New("relay down"))
	n, err := New(Config{Journal: l.fn, Channels: map[string]Channel{"simulated": sim}, Routes: []Route{{Channel: "simulated", MinSeverity: "info"}},
		QueueLen: 2, Attempts: 3})
	if err != nil {
		t.Fatal(err)
	}
	var slept []time.Duration
	var mu sync.Mutex
	block := make(chan struct{})
	n.sleep = func(ctx context.Context, d time.Duration) error {
		mu.Lock()
		slept = append(slept, d)
		mu.Unlock()
		<-block
		return nil
	}
	defer n.Close()
	start := time.Now()
	var errs int
	for i := 0; i < 10; i++ {
		if n.Emit(context.Background(), alert("a"+string(rune('0'+i)), detect.SevHigh, "acme")) != nil {
			errs++
		}
	}
	if time.Since(start) > time.Second {
		t.Fatal("Emit blocked")
	}
	if errs == 0 || n.Stats()[0].Dropped == 0 {
		t.Fatalf("full queue not reported: %+v", n.Stats())
	}
	close(block)
	waitFor(t, func() bool {
		return n.Stats()[0].Failed >= 1 && n.Stats()[0].Queued == 0 && l.n() == int(n.Stats()[0].Failed)
	})
	st := n.Stats()[0]
	if st.Retried != 2*st.Failed || !strings.Contains(st.LastError, "relay down") {
		t.Fatalf("%+v", st)
	}
	mu.Lock()
	if len(slept) < 2 || slept[1] != 2*slept[0] {
		t.Fatalf("no doubling backoff: %v", slept)
	}
	mu.Unlock()
	if e := l.entries[0]; e["kind"] != "blue.notify.failed" || e["alert"] == "" || strings.Contains(e["reason"], "203.0.113.9") {
		t.Fatalf("%v", e)
	}
	// Recovery: the next alerts go through.
	sim.Fail(nil)
	_ = n.Emit(context.Background(), alert("ok", detect.SevHigh, "acme"))
	waitFor(t, func() bool { return len(sim.Messages()) == 1 })
}

func TestConfigErrors(t *testing.T) {
	sim := &Simulated{}
	for name, cfg := range map[string]Config{
		"no journal":      {Channels: map[string]Channel{"simulated": sim}},
		"unknown channel": {Journal: (&ledger{}).fn, Routes: []Route{{Channel: "chat"}}},
		"bad severity":    {Journal: (&ledger{}).fn, Channels: map[string]Channel{"simulated": sim}, Routes: []Route{{Channel: "simulated", MinSeverity: "urgent"}}},
		"bad org":         {Journal: (&ledger{}).fn, Channels: map[string]Channel{"simulated": sim}, Routes: []Route{{Channel: "simulated", Orgs: []string{"a b"}}}},
	} {
		if _, err := New(cfg); !errors.Is(err, ErrConfig) {
			t.Errorf("%s: %v", name, err)
		}
	}
	secret := "S3CRET-0123456789-0123456789-abcdef"
	for name, env := range map[string]map[string]string{
		"webhook without secret": {EnvWebhookURL: "https://hooks.example/x"},
		"short secret":           {EnvWebhookURL: "https://hooks.example/x", EnvWebhookSecret: "short"},
		"webhook in clear":       {EnvWebhookURL: "http://hooks.example/" + secret, EnvWebhookSecret: secret},
		"chat in clear":          {EnvChatURL: "http://hooks.example/" + secret},
		"bad routing key":        {EnvOnCallKey: "x"},
		"mail header injection":  {EnvSMTPAddr: "smtp.example:587", EnvMailFrom: "soc@example.com\r\nBcc: x@evil.example", EnvMailTo: "a@example.com"},
		"mail named":             {EnvSMTPAddr: "smtp.example:587", EnvMailFrom: "SOC <soc@example.com>", EnvMailTo: "a@example.com"},
		"user without password":  {EnvSMTPAddr: "smtp.example:587", EnvSMTPUser: "u", EnvMailFrom: "soc@example.com", EnvMailTo: "a@example.com"},
	} {
		_, err := ChannelsFromEnv(func(k string) string { return env[k] }, now)
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		if strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), "S3CRET") {
			t.Errorf("%s: secret in the error", name)
		}
	}
	chs, err := ChannelsFromEnv(func(k string) string {
		return map[string]string{EnvChatURL: "https://hooks.example/T0/B0/xyz", EnvOnCallKey: "R0123456789abcdef0123456789abcdef", EnvSimulate: "1"}[k]
	}, now)
	if err != nil || len(chs) != 3 {
		t.Fatalf("%v %v", chs, err)
	}
}

func TestWebhookSigned(t *testing.T) {
	secret := strings.Repeat("k", 32)
	var got struct {
		ts, sig string
		body    []byte
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got.ts, got.sig = r.Header.Get("X-Ghost-Timestamp"), r.Header.Get("X-Ghost-Signature")
		got.body, _ = io.ReadAll(r.Body)
	}))
	defer srv.Close()
	w, err := NewWebhook(srv.URL+"/hook", secret, now)
	if err != nil {
		t.Fatal(err)
	}
	m := Message{Alert: "a1", Rule: "r", Severity: "high", Org: "acme"}
	if err := w.Send(context.Background(), m); err != nil {
		t.Fatal(err)
	}
	if got.ts != strconv.FormatInt(t0.Unix(), 10) || got.sig != Sign([]byte(secret), got.ts, got.body) || Sign([]byte("other"), got.ts, got.body) == got.sig {
		t.Fatalf("%+v", got)
	}
	var back Message
	if json.Unmarshal(got.body, &back) != nil || back.Alert != "a1" {
		t.Fatal("body")
	}
	failing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("internal details " + secret))
	}))
	defer failing.Close()
	w2, _ := NewWebhook(failing.URL, secret, now)
	if err := w2.Send(context.Background(), m); err == nil || strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), "internal") {
		t.Fatalf("%v", err)
	}
}

func TestChatAndOnCall(t *testing.T) {
	var bodies []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var b map[string]any
		_ = json.NewDecoder(r.Body).Decode(&b)
		bodies = append(bodies, b)
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()
	m := Message{Alert: "a1", Rule: "auth.failures.source", Title: "Repeated failures", Severity: "high", Org: "acme", Count: 20, Attack: []string{"T1110"}}
	c, _ := NewChat(srv.URL)
	if err := c.Send(context.Background(), m); err != nil {
		t.Fatal(err)
	}
	o, _ := NewOnCall("R0123456789abcdef0123456789abcdef")
	o.endpoint = srv.URL
	if err := o.Send(context.Background(), m); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(bodies[0]["text"].(string), "[GHOST HIGH] Repeated failures") {
		t.Fatalf("%v", bodies[0])
	}
	pd := bodies[1]
	if pd["event_action"] != "trigger" || pd["dedup_key"] != "ghost-a1" || pd["payload"].(map[string]any)["severity"] != "error" {
		t.Fatalf("%v", pd)
	}
}

// The e-mail headers stay on one line whatever the content, and a relay
// without STARTTLS is refused (nothing in clear).
func TestEmail(t *testing.T) {
	e, err := NewEmail("127.0.0.1:1", "", "", "soc@example.com", "a@example.com, b@example.com", now)
	if err != nil {
		t.Fatal(err)
	}
	raw := string(e.compose(Message{Alert: "a1", Title: "Évènement\r\nBcc: x@evil.example", Severity: "high", Org: "acme"}))
	head, _, _ := strings.Cut(raw, "\r\n\r\n")
	for _, line := range strings.Split(head, "\r\n") {
		if strings.HasPrefix(strings.ToLower(line), "bcc:") {
			t.Fatalf("header injected:\n%s", head)
		}
	}
	if !strings.Contains(head, "Subject: =?utf-8?q?") || !strings.Contains(head, "To: a@example.com, b@example.com") {
		t.Fatalf("%s", head)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		r := bufio.NewReader(c)
		_, _ = io.WriteString(c, "220 relay ready\r\n")
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			switch {
			case strings.HasPrefix(line, "EHLO"):
				_, _ = io.WriteString(c, "250-relay\r\n250 AUTH PLAIN\r\n")
			case strings.HasPrefix(line, "QUIT"):
				_, _ = io.WriteString(c, "221 bye\r\n")
				return
			default:
				_, _ = io.WriteString(c, "250 ok\r\n")
			}
		}
	}()
	e2, _ := NewEmail(ln.Addr().String(), "u", "p4ssword", "soc@example.com", "a@example.com", now)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := e2.Send(ctx, Message{Alert: "a1"}); err == nil || !strings.Contains(err.Error(), "STARTTLS") || strings.Contains(err.Error(), "p4ssword") {
		t.Fatalf("relay without STARTTLS: %v", err)
	}
}

// An entity taken from observed data cannot alert a whole chat channel nor
// show a disguised link: the chat format's control sequences are escaped.
func TestChatEscapesControlSequences(t *testing.T) {
	var text string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var b map[string]string
		_ = json.NewDecoder(r.Body).Decode(&b)
		text = b["text"]
	}))
	defer srv.Close()
	c, _ := NewChat(srv.URL)
	m := Message{Alert: "a1", Rule: "auth.failures.account", Title: "Failures & more", Severity: "high", Org: "acme",
		Entity: &monitor.Key{Kind: monitor.EntityUser, Value: "<!channel> <https://evil.example|reset>"}}
	if err := c.Send(context.Background(), m); err != nil {
		t.Fatal(err)
	}
	if strings.ContainsAny(text, "<>") || !strings.Contains(text, "&lt;!channel&gt;") || !strings.Contains(text, "Failures &amp; more") {
		t.Fatalf("%q", text)
	}
}
