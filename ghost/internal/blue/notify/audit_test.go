// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package notify

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/detect"
)

// AUD-05: every rule GHOST ships has a plain-language explanation.
func TestEveryBuiltinRuleIsExplained(t *testing.T) {
	ids := []string{detect.SaturationRule, detect.SilenceRule}
	for _, r := range detect.Builtin() {
		ids = append(ids, r.ID)
	}
	for _, id := range ids {
		p, ok := explanations[id]
		if !ok || p.What == "" || p.Consequence == "" || p.Action == "" || p.Urgency == "" {
			t.Errorf("rule %s has no complete explanation", id)
		}
	}
	if g := Explain("custom.rule"); g.What == "" || g.Action == "" {
		t.Error("unknown rule without a generic explanation")
	}
}

func TestEmailIsReadableByANonSpecialist(t *testing.T) {
	e, err := NewEmail("127.0.0.1:1", "", "", "soc@example.com", "a@example.com", now)
	if err != nil {
		t.Fatal(err)
	}
	a := alert("a1", detect.SevHigh, "acme")
	a.Rule = "auth.success-after-failures"
	m := Message{Alert: a.ID, Rule: a.Rule, Title: a.Title, Severity: "high", Org: "acme", Count: 3,
		FirstSeen: t0, LastSeen: t0, Explain: Explain(a.Rule)}
	raw := string(e.compose(m))
	for _, want := range []string{"Niveau de risque : ÉLEVÉ", "Ce qui s'est passé :", "Que faire :", "immédiatement", "Pour les spécialistes"} {
		if !strings.Contains(raw, want) {
			t.Errorf("e-mail misses %q:\n%s", want, raw)
		}
	}
}

// AUD-10: a channel that fails for good hands the alert to the route's
// fallback; the ledger keeps both the failure and the delivery.
func TestFallbackChannel(t *testing.T) {
	l := &ledger{}
	mail, hook := &Simulated{}, &Simulated{}
	mail.Fail(errors.New("relay down"))
	n, err := New(Config{Journal: l.fn, Attempts: 1, Channels: map[string]Channel{"email": mail, "webhook": hook},
		Routes: []Route{{Channel: "email", Fallback: "webhook"}}})
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	_ = n.Emit(context.Background(), alert("a1", detect.SevHigh, "acme"))
	waitFor(t, func() bool { return len(hook.Messages()) == 1 && l.n() == 2 })
	kinds := map[string]string{}
	for _, e := range l.entries {
		kinds[e["kind"]] = e["channel"]
	}
	if kinds["blue.notify.failed"] != "simulated" || kinds["blue.notify.delivered"] != "simulated" {
		t.Fatalf("ledger: %v", l.entries)
	}
	if _, err := New(Config{Journal: l.fn, Channels: map[string]Channel{"email": mail},
		Routes: []Route{{Channel: "email", Fallback: "chat"}}}); !errors.Is(err, ErrConfig) {
		t.Fatalf("unknown fallback accepted: %v", err)
	}
}

// AUD-10: a quiet window sends one message per rule and organization, and
// the next message says how many were held back.
func TestQuietWindow(t *testing.T) {
	sim := &Simulated{}
	var mu sync.Mutex
	clock := t0
	n, err := New(Config{Journal: (&ledger{}).fn, Channels: map[string]Channel{"simulated": sim},
		Routes: []Route{{Channel: "simulated", QuietMinutes: 10}},
		Clock:  func() time.Time { mu.Lock(); defer mu.Unlock(); return clock }})
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	for i := 0; i < 50; i++ {
		_ = n.Emit(context.Background(), alert("a", detect.SevHigh, "acme"))
	}
	_ = n.Emit(context.Background(), alert("b", detect.SevHigh, "other")) // other org: its own window
	waitFor(t, func() bool { return len(sim.Messages()) == 2 })
	mu.Lock()
	clock = t0.Add(11 * time.Minute)
	mu.Unlock()
	_ = n.Emit(context.Background(), alert("c", detect.SevHigh, "acme"))
	waitFor(t, func() bool { return len(sim.Messages()) == 3 })
	if last := sim.Messages()[2]; last.HeldBefore != 49 || !strings.Contains(last.Body(), "regroupées") {
		t.Fatalf("held before: %+v", last)
	}
	if st := n.Stats()[0]; st.Held != 49 {
		t.Fatalf("stats: %+v", st)
	}
}

// AUD-10: port 465 (or GHOST_BLUE_NOTIFY_SMTP_TLS=implicit) speaks TLS from
// the first byte.
func TestEmailImplicitTLS(t *testing.T) {
	srv := httptest.NewTLSServer(nil) // only for a certificate valid for 127.0.0.1
	defer srv.Close()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: srv.TLS.Certificates, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	got := make(chan string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		r := bufio.NewReader(c)
		_, _ = io.WriteString(c, "220 relay ready\r\n")
		var data strings.Builder
		inData := false
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			switch {
			case inData && line == ".\r\n":
				inData = false
				got <- data.String()
				_, _ = io.WriteString(c, "250 queued\r\n")
			case inData:
				data.WriteString(line)
			case strings.HasPrefix(line, "EHLO"):
				_, _ = io.WriteString(c, "250-relay\r\n250 AUTH PLAIN\r\n")
			case strings.HasPrefix(line, "AUTH"):
				_, _ = io.WriteString(c, "235 authenticated\r\n")
			case strings.HasPrefix(line, "DATA"):
				inData = true
				_, _ = io.WriteString(c, "354 go\r\n")
			case strings.HasPrefix(line, "QUIT"):
				_, _ = io.WriteString(c, "221 bye\r\n")
				return
			default:
				_, _ = io.WriteString(c, "250 ok\r\n")
			}
		}
	}()
	env := map[string]string{EnvSMTPAddr: ln.Addr().String(), EnvMailFrom: "soc@example.com", EnvMailTo: "a@example.com",
		EnvSMTPUser: "u", EnvSMTPPassword: "p", EnvSMTPTLS: "implicit"}
	chans, err := ChannelsFromEnv(func(k string) string { return env[k] }, now)
	if err != nil {
		t.Fatal(err)
	}
	e := chans[ChannelEmail].(*Email)
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	e.roots, e.host = pool, "127.0.0.1"
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := e.Send(ctx, Message{Alert: "a1", Severity: "high", Explain: Explain("auth.failures.source")}); err != nil {
		t.Fatal(err)
	}
	if body := <-got; !strings.Contains(body, "Que faire") {
		t.Fatalf("body: %s", body)
	}
	env[EnvSMTPTLS] = "bogus"
	if _, err := ChannelsFromEnv(func(k string) string { return env[k] }, now); !errors.Is(err, ErrConfig) {
		t.Fatalf("bad TLS mode accepted: %v", err)
	}
}

// AUD-10: the heartbeat pings an outside supervisor at start and then on
// its interval, so that GHOST being down is noticed.
func TestHeartbeat(t *testing.T) {
	var mu sync.Mutex
	pings := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		pings++
		mu.Unlock()
	}))
	defer srv.Close()
	env := map[string]string{EnvHeartbeatURL: srv.URL + "/ping/abc", EnvHeartbeatMinutes: "5"}
	hb, every, err := HeartbeatFromEnv(func(k string) string { return env[k] })
	if err != nil || hb == nil || every != 5*time.Minute {
		t.Fatalf("%v %v %v", hb, every, err)
	}
	n, err := New(Config{Journal: (&ledger{}).fn, Heartbeat: hb, HeartbeatEvery: every})
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	waitFor(t, func() bool { mu.Lock(); defer mu.Unlock(); return pings == 1 })
	waitFor(t, func() bool {
		for _, s := range n.Stats() {
			if s.Channel == "heartbeat" && s.Sent == 1 {
				return true
			}
		}
		return false
	})
	env[EnvHeartbeatMinutes] = "0"
	if _, _, err := HeartbeatFromEnv(func(k string) string { return env[k] }); !errors.Is(err, ErrConfig) {
		t.Fatalf("bad interval accepted: %v", err)
	}
}

// C12: a message without explanation (console notices) takes its title as
// "what happened": the subject and the short text are never empty.
func TestSubjectNeverEmpty(t *testing.T) {
	e, err := NewEmail("127.0.0.1:1", "", "", "soc@example.com", "a@example.com", now)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		m    Message
		want string
	}{
		{Message{Alert: "x", Rule: "remediation.overdue", Title: "Correctif en retard", Severity: "high", Org: "Labo"}, "Correctif en retard (Labo)"},
		{Message{Alert: "x", Rule: "ghost.heartbeat", Severity: "info"}, "Notification GHOST (ghost.heartbeat)."},
	} {
		raw := string(e.compose(tc.m))
		head, body, _ := strings.Cut(raw, "\r\n\r\n")
		dec := new(mime.WordDecoder)
		var subject string
		for _, line := range strings.Split(head, "\r\n") {
			if v, ok := strings.CutPrefix(line, "Subject: "); ok {
				if subject, err = dec.DecodeHeader(v); err != nil {
					t.Fatal(err)
				}
			}
		}
		if !strings.Contains(subject, tc.want) || strings.Contains(subject, "]  ") {
			t.Errorf("subject %q, want %q", subject, tc.want)
		}
		if strings.Contains(body, "Que faire : \r\n") || strings.Contains(body, "Pourquoi c'est important : \r\n") {
			t.Errorf("empty lines in the body:\n%s", body)
		}
		if s := shortText(tc.m, 300); strings.Contains(s, ":  ") || strings.HasSuffix(s, ": ") {
			t.Errorf("short text %q", s)
		}
	}
}
