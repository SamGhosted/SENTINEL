// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package notify

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/detect"
)

type capture struct {
	mu   sync.Mutex
	reqs []*http.Request
	body []string
}

func (c *capture) server(t *testing.T) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		c.mu.Lock()
		c.reqs, c.body = append(c.reqs, r), append(c.body, string(b))
		c.mu.Unlock()
	}))
	t.Cleanup(srv.Close)
	return srv
}

func msg() Message {
	a := alert("a1", detect.SevHigh, "acme")
	a.Rule = "web.attack-requests.source"
	return Message{Alert: a.ID, Rule: a.Rule, Title: "x <!channel> *bold*", Severity: "high", Org: "acme", Count: 6, Explain: Explain(a.Rule)}
}

func TestTeamsAdaptiveCard(t *testing.T) {
	c := &capture{}
	srv := c.server(t)
	tm, err := NewTeams(srv.URL + "/workflows/abc")
	if err != nil {
		t.Fatal(err)
	}
	if err := tm.Send(context.Background(), msg()); err != nil {
		t.Fatal(err)
	}
	var card struct {
		Type        string
		Attachments []struct {
			ContentType string
			Content     struct {
				Type string
				Body []struct{ Text string }
			}
		}
	}
	if err := json.Unmarshal([]byte(c.body[0]), &card); err != nil || card.Type != "message" ||
		card.Attachments[0].ContentType != "application/vnd.microsoft.card.adaptive" || card.Attachments[0].Content.Type != "AdaptiveCard" {
		t.Fatalf("%v %s", err, c.body[0])
	}
	if !strings.Contains(c.body[0], "Que faire") {
		t.Fatal("no plain explanation")
	}
	if _, err := NewTeams("http://teams.example/x"); !errors.Is(err, ErrConfig) {
		t.Fatal("clear-text URL accepted")
	}
}

func TestTelegram(t *testing.T) {
	c := &capture{}
	srv := c.server(t)
	tg, err := NewTelegram("123456789:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsawZZ", "-1001234567890")
	if err != nil {
		t.Fatal(err)
	}
	tg.endpoint = srv.URL + "/bot123/sendMessage"
	if err := tg.Send(context.Background(), msg()); err != nil {
		t.Fatal(err)
	}
	var b map[string]any
	_ = json.Unmarshal([]byte(c.body[0]), &b)
	if b["chat_id"] != "-1001234567890" || b["parse_mode"] != nil || !strings.Contains(b["text"].(string), "Que faire") {
		t.Fatalf("%s", c.body[0])
	}
	for _, bad := range [][2]string{{"nope", "1"}, {"123456789:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsawZZ", "x y"}} {
		if _, err := NewTelegram(bad[0], bad[1]); !errors.Is(err, ErrConfig) {
			t.Errorf("accepted %v", bad)
		}
	}
}

func TestSMS(t *testing.T) {
	c := &capture{}
	srv := c.server(t)
	tw, err := NewSMS("AC"+strings.Repeat("0a", 16), strings.Repeat("t", 32), "+33700000000", "+33612345678, +33698765432", "", "")
	if err != nil {
		t.Fatal(err)
	}
	tw.twilioBase = srv.URL
	if err := tw.Send(context.Background(), msg()); err != nil {
		t.Fatal(err)
	}
	if len(c.reqs) != 2 {
		t.Fatalf("%d requests", len(c.reqs))
	}
	form, _ := url.ParseQuery(c.body[0])
	if u, p, _ := c.reqs[0].BasicAuth(); u == "" || p == "" || form.Get("To") != "+33612345678" || len([]rune(form.Get("Body"))) > MaxSMS {
		t.Fatalf("twilio request: %v %s", c.reqs[0].URL, c.body[0])
	}
	gw, err := NewSMS("", "", "", "+33612345678", srv.URL+"/sms", "gateway-token-1234567")
	if err != nil {
		t.Fatal(err)
	}
	if err := gw.Send(context.Background(), msg()); err != nil {
		t.Fatal(err)
	}
	if c.reqs[2].Header.Get("Authorization") != "Bearer gateway-token-1234567" || !strings.Contains(c.body[2], `"to":"+33612345678"`) {
		t.Fatalf("gateway request: %s", c.body[2])
	}
	for _, bad := range [][6]string{
		{"", "", "", "0612345678", srv.URL, "gateway-token-1234567"}, // not E.164
		{"ACx", "t", "+33700000000", "+33612345678", "", ""},         // bad SID
		{"", "", "", "+33612345678", "", ""},                         // nothing
	} {
		if _, err := NewSMS(bad[0], bad[1], bad[2], bad[3], bad[4], bad[5]); !errors.Is(err, ErrConfig) {
			t.Errorf("accepted %v", bad)
		}
	}
	if got := shortText(msg(), 40); len([]rune(got)) != 40 || !strings.HasSuffix(got, "…") {
		t.Fatalf("short text: %q", got)
	}
	env := map[string]string{EnvTelegramToken: "123456789:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsawZZ"}
	if _, err := ChannelsFromEnv(func(k string) string { return env[k] }, now); !errors.Is(err, ErrConfig) {
		t.Fatal("half-configured Telegram accepted")
	}
}
