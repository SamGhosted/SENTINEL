// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/SamGhosted/SENTINEL/ghost/internal/pqtls"
	"io"
	"net"
	"net/http"
	"net/mail"
	"net/smtp"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ErrSend reports a failed delivery (never with a secret).
var ErrSend = errors.New("notify: delivery failed")

// checkURL accepts https, or http to a loopback address (local relays,
// tests).
func checkURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" {
		return nil, errors.New("invalid URL")
	}
	switch u.Scheme {
	case "https":
	case "http":
		ip := net.ParseIP(u.Hostname())
		if ip == nil || !ip.IsLoopback() {
			return nil, errors.New("the URL must be https (http only to a loopback address)")
		}
	default:
		return nil, errors.New("the URL must be https")
	}
	return u, nil
}

func newClient(roots *x509.CertPool) *http.Client {
	return &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			Proxy:                  http.ProxyFromEnvironment,
			TLSClientConfig:        pqtls.Prefer(&tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots}),
			MaxResponseHeaderBytes: 16 << 10,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// post sends JSON and accepts any 2xx. The answer is read (bounded) and
// discarded: it is never copied into an error.
func post(ctx context.Context, c *http.Client, u string, body []byte, headers map[string]string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("%w: request", ErrSend)
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := c.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return fmt.Errorf("%w: interrupted", ErrSend)
		}
		return fmt.Errorf("%w: connection failed", ErrSend) // the URL may hold a secret: not in the message
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("%w: status %d", ErrSend, resp.StatusCode)
	}
	return nil
}

// Webhook posts the message as JSON, signed: header X-Ghost-Signature is
// "sha256=" + hex(HMAC-SHA256(secret, timestamp "." body)), with the
// timestamp in X-Ghost-Timestamp (the receiver checks both, and refuses an
// old timestamp: no replay).
type Webhook struct {
	url    string
	secret []byte
	client *http.Client
	now    func() time.Time
}

// NewWebhook checks the URL and the secret (at least 32 bytes).
func NewWebhook(rawURL, secret string, now func() time.Time) (*Webhook, error) {
	u, err := checkURL(rawURL)
	if err != nil {
		return nil, fmt.Errorf("%w: webhook: %v", ErrConfig, err)
	}
	if len(secret) < 32 {
		return nil, fmt.Errorf("%w: webhook: the signing secret must be at least 32 bytes", ErrConfig)
	}
	return &Webhook{url: u.String(), secret: []byte(secret), client: newClient(nil), now: now}, nil
}

func (*Webhook) Name() string { return ChannelWebhook }

// Sign computes the signature of body at ts (also used by receivers).
func Sign(secret []byte, ts string, body []byte) string {
	m := hmac.New(sha256.New, secret)
	m.Write([]byte(ts))
	m.Write([]byte{'.'})
	m.Write(body)
	return "sha256=" + hex.EncodeToString(m.Sum(nil))
}

func (w *Webhook) Send(ctx context.Context, m Message) error {
	body, _ := json.Marshal(m)
	ts := strconv.FormatInt(w.now().Unix(), 10)
	return post(ctx, w.client, w.url, body, map[string]string{
		"X-Ghost-Timestamp": ts, "X-Ghost-Signature": Sign(w.secret, ts, body)})
}

// Chat posts {"text": ...} to an incoming webhook (the Slack format, also
// read by several other chat tools). The URL is the secret.
type Chat struct {
	url    string
	client *http.Client
}

// NewChat checks the URL.
func NewChat(rawURL string) (*Chat, error) {
	u, err := checkURL(rawURL)
	if err != nil {
		return nil, fmt.Errorf("%w: chat: %v", ErrConfig, err)
	}
	return &Chat{url: u.String(), client: newClient(nil)}, nil
}

func (*Chat) Name() string { return ChannelChat }

// chatEscape neutralizes the control sequences of the Slack text format
// (and of the tools reading it): "<!channel>" or "<!here>" would alert a
// whole channel, "<https://…|label>" would show a disguised link. An alert's
// title or entity can come from observed, possibly forged, data.
var chatEscape = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")

func (c *Chat) Send(ctx context.Context, m Message) error {
	body, _ := json.Marshal(map[string]string{"text": chatEscape.Replace(m.Body())})
	return post(ctx, c.client, c.url, body, nil)
}

// OnCall triggers an incident in an on-call service through the PagerDuty
// Events API v2; the alert ID is the deduplication key (one incident per
// alert, whatever the retries).
type OnCall struct {
	key      string
	endpoint string
	client   *http.Client
}

// PagerDutyEvents is the Events API v2 endpoint.
const PagerDutyEvents = "https://events.pagerduty.com/v2/enqueue"

// NewOnCall checks the routing key.
func NewOnCall(routingKey string) (*OnCall, error) {
	if len(routingKey) < 20 || len(routingKey) > 64 || strings.ContainsAny(routingKey, " \t\r\n\"") {
		return nil, fmt.Errorf("%w: on-call: invalid routing key", ErrConfig)
	}
	return &OnCall{key: routingKey, endpoint: PagerDutyEvents, client: newClient(nil)}, nil
}

func (*OnCall) Name() string { return ChannelOnCall }

func pdSeverity(s string) string {
	switch s {
	case "critical":
		return "critical"
	case "high":
		return "error"
	case "medium":
		return "warning"
	}
	return "info"
}

func (o *OnCall) Send(ctx context.Context, m Message) error {
	summary := m.Text()
	if len(summary) > 1024 {
		summary = summary[:1024]
	}
	body, _ := json.Marshal(map[string]any{
		"routing_key": o.key, "event_action": "trigger", "dedup_key": "ghost-" + m.Alert,
		"payload": map[string]any{
			"summary": summary, "source": "ghost:" + m.Org, "severity": pdSeverity(m.Severity),
			"custom_details": map[string]any{"rule": m.Rule, "attack": m.Attack, "count": m.Count, "alert": m.Alert},
		},
	})
	return post(ctx, o.client, o.endpoint, body, nil)
}

// Email sends through an SMTP relay, always encrypted: TLS from the first
// byte on port 465 (SMTPS), STARTTLS required on any other port (a relay
// that does not offer it is refused: no message in clear).
type Email struct {
	addr, host string
	user, pass string
	from       string
	to         []string
	roots      *x509.CertPool
	now        func() time.Time
	implicit   bool // TLS from the first byte, whatever the port
}

// NewEmail checks the relay (host:port), the addresses and the
// credentials (user and password together, or none).
func NewEmail(addr, user, pass, from, to string, now func() time.Time) (*Email, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil || host == "" {
		return nil, fmt.Errorf("%w: email: the relay must be host:port", ErrConfig)
	}
	if (user == "") != (pass == "") {
		return nil, fmt.Errorf("%w: email: user and password go together", ErrConfig)
	}
	e := &Email{addr: addr, host: host, user: user, pass: pass, now: now}
	if e.from, err = address(from); err != nil {
		return nil, fmt.Errorf("%w: email: sender: %v", ErrConfig, err)
	}
	for _, t := range strings.Split(to, ",") {
		a, err := address(strings.TrimSpace(t))
		if err != nil {
			return nil, fmt.Errorf("%w: email: recipient: %v", ErrConfig, err)
		}
		e.to = append(e.to, a)
	}
	if len(e.to) > 50 {
		return nil, fmt.Errorf("%w: email: at most 50 recipients", ErrConfig)
	}
	return e, nil
}

// address accepts a bare address only (no name, no line break: no header
// injection).
func address(s string) (string, error) {
	if s == "" || strings.ContainsAny(s, "\r\n<>\",;") {
		return "", errors.New("a bare address is required")
	}
	a, err := mail.ParseAddress(s)
	if err != nil || a.Name != "" || a.Address != s {
		return "", errors.New("a bare address is required")
	}
	return a.Address, nil
}

func (*Email) Name() string { return ChannelEmail }

// oneLine keeps a header value on one line.
func oneLine(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r < 0x20 {
			return ' '
		}
		return r
	}, s)
}

// oneLineKeepNL removes control characters except line feeds (a body may
// span lines; a header may not).
func oneLineKeepNL(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\n' {
			return r
		}
		if r == '\r' || r < 0x20 {
			return ' '
		}
		return r
	}, s)
}

// compose builds the message (headers on one line each, UTF-8 body).
func (e *Email) compose(m Message) []byte {
	var b strings.Builder
	subject := oneLine(fmt.Sprintf("[GHOST %s] %s (%s)", severityFR(m.Severity), m.plain().What, m.Org))
	fmt.Fprintf(&b, "From: %s\r\nTo: %s\r\nSubject: %s\r\nDate: %s\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n",
		e.from, strings.Join(e.to, ", "), mimeWord(subject), e.now().UTC().Format(time.RFC1123Z))
	body, _ := json.MarshalIndent(m, "", "  ")
	b.WriteString(strings.ReplaceAll(oneLineKeepNL(m.Body()), "\n", "\r\n"))
	b.WriteString("\r\n\r\n--\r\nDétail technique (JSON) :\r\n")
	b.WriteString(strings.ReplaceAll(string(body), "\n", "\r\n"))
	b.WriteString("\r\n")
	return []byte(b.String())
}

// mimeWord encodes a non-ASCII subject (RFC 2047).
func mimeWord(s string) string {
	for _, r := range s {
		if r > 0x7e {
			return mimeQ(s)
		}
	}
	return s
}

func mimeQ(s string) string {
	var b strings.Builder
	b.WriteString("=?utf-8?q?")
	for _, c := range []byte(s) {
		switch {
		case c == ' ':
			b.WriteByte('_')
		case c >= '0' && c <= '9', c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z':
			b.WriteByte(c)
		default:
			fmt.Fprintf(&b, "=%02X", c)
		}
	}
	b.WriteString("?=")
	return b.String()
}

// implicitTLS reports whether the relay speaks TLS from the first byte
// (SMTPS, RFC 8314) rather than upgrading with STARTTLS: port 465, or the
// explicit choice GHOST_BLUE_NOTIFY_SMTP_TLS=implicit.
func (e *Email) implicitTLS() bool {
	if e.implicit {
		return true
	}
	_, port, _ := net.SplitHostPort(e.addr)
	return port == "465"
}

func (e *Email) Send(ctx context.Context, m Message) error {
	tcfg := pqtls.Prefer(&tls.Config{ServerName: e.host, RootCAs: e.roots, MinVersion: tls.VersionTLS12})
	var conn net.Conn
	var err error
	if e.implicitTLS() {
		d := tls.Dialer{NetDialer: &net.Dialer{Timeout: 15 * time.Second}, Config: tcfg}
		conn, err = d.DialContext(ctx, "tcp", e.addr)
	} else {
		d := net.Dialer{Timeout: 15 * time.Second}
		conn, err = d.DialContext(ctx, "tcp", e.addr)
	}
	if err != nil {
		return fmt.Errorf("%w: relay unreachable", ErrSend)
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	c, err := smtp.NewClient(conn, e.host)
	if err != nil {
		_ = conn.Close()
		return fmt.Errorf("%w: relay", ErrSend)
	}
	defer func() { _ = c.Close() }()
	if !e.implicitTLS() {
		if ok, _ := c.Extension("STARTTLS"); !ok {
			return fmt.Errorf("%w: the relay does not offer STARTTLS: nothing sent in clear", ErrSend)
		}
		if err := c.StartTLS(tcfg); err != nil {
			return fmt.Errorf("%w: STARTTLS failed", ErrSend)
		}
	}
	if e.user != "" {
		if err := c.Auth(smtp.PlainAuth("", e.user, e.pass, e.host)); err != nil {
			return fmt.Errorf("%w: authentication refused", ErrSend)
		}
	}
	if err := c.Mail(e.from); err != nil {
		return fmt.Errorf("%w: sender refused", ErrSend)
	}
	for _, t := range e.to {
		if err := c.Rcpt(t); err != nil {
			return fmt.Errorf("%w: recipient refused", ErrSend)
		}
	}
	w, err := c.Data()
	if err != nil {
		return fmt.Errorf("%w: data refused", ErrSend)
	}
	if _, err := w.Write(e.compose(m)); err != nil {
		return fmt.Errorf("%w: write", ErrSend)
	}
	if err := w.Close(); err != nil {
		return fmt.Errorf("%w: message refused", ErrSend)
	}
	return c.Quit()
}

// Simulated records the messages (tests, laboratory); it can be told to
// fail.
type Simulated struct {
	mu   sync.Mutex
	msgs []Message
	fail error
}

func (*Simulated) Name() string { return ChannelSimulated }

// Fail makes the next sends fail with err (nil: succeed).
func (s *Simulated) Fail(err error) { s.mu.Lock(); s.fail = err; s.mu.Unlock() }

func (s *Simulated) Send(ctx context.Context, m Message) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fail != nil {
		return s.fail
	}
	s.msgs = append(s.msgs, m)
	return nil
}

// Messages returns the recorded messages.
func (s *Simulated) Messages() []Message {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Message(nil), s.msgs...)
}

// Environment variables (documented in .env.example).
const (
	EnvWebhookURL    = "GHOST_BLUE_NOTIFY_WEBHOOK_URL"
	EnvWebhookSecret = "GHOST_BLUE_NOTIFY_WEBHOOK_SECRET" // #nosec G101 -- the name of a variable
	EnvChatURL       = "GHOST_BLUE_NOTIFY_CHAT_URL"
	EnvOnCallKey     = "GHOST_BLUE_NOTIFY_ONCALL_KEY"
	EnvSMTPAddr      = "GHOST_BLUE_NOTIFY_SMTP_ADDR"
	EnvSMTPUser      = "GHOST_BLUE_NOTIFY_SMTP_USER"
	EnvSMTPPassword  = "GHOST_BLUE_NOTIFY_SMTP_PASSWORD" // #nosec G101 -- the name of a variable
	EnvMailFrom      = "GHOST_BLUE_NOTIFY_MAIL_FROM"
	EnvMailTo        = "GHOST_BLUE_NOTIFY_MAIL_TO"
	EnvSimulate      = "GHOST_BLUE_NOTIFY_SIMULATE"
	// EnvConsoleURL is the console's https address: messages link to the
	// alert there (E9). Not a secret.
	EnvConsoleURL = "GHOST_BLUE_NOTIFY_CONSOLE_URL"
	// EnvSMTPTLS forces the TLS mode of the relay: "implicit" (SMTPS) or
	// "starttls"; empty: implicit on port 465, STARTTLS elsewhere.
	EnvSMTPTLS = "GHOST_BLUE_NOTIFY_SMTP_TLS"
)

// Heartbeat pings an outside supervisor ("dead man's switch": a service
// that raises the alarm when the pings stop) with an HTTPS GET. The URL is
// a secret (it identifies the check).
type Heartbeat struct {
	url    string
	client *http.Client
}

// Environment variables of the heartbeat.
const (
	EnvHeartbeatURL     = "GHOST_BLUE_NOTIFY_HEARTBEAT_URL"
	EnvHeartbeatMinutes = "GHOST_BLUE_NOTIFY_HEARTBEAT_MINUTES"
)

// NewHeartbeat checks the URL (https, or http to a loopback address).
func NewHeartbeat(rawURL string) (*Heartbeat, error) {
	u, err := checkURL(rawURL)
	if err != nil {
		return nil, fmt.Errorf("%w: heartbeat: %v", ErrConfig, err)
	}
	return &Heartbeat{url: u.String(), client: newClient(nil)}, nil
}

func (*Heartbeat) Name() string { return "heartbeat" }

// Send pings the supervisor; the message is ignored.
func (h *Heartbeat) Send(ctx context.Context, _ Message) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, h.url, nil)
	if err != nil {
		return fmt.Errorf("%w: heartbeat request", ErrSend)
	}
	resp, err := h.client.Do(req)
	if err != nil {
		return fmt.Errorf("%w: heartbeat unreachable", ErrSend)
	}
	_ = resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("%w: heartbeat HTTP %d", ErrSend, resp.StatusCode)
	}
	return nil
}

// HeartbeatFromEnv returns the heartbeat and its interval, or nil.
func HeartbeatFromEnv(getenv func(string) string) (*Heartbeat, time.Duration, error) {
	u := getenv(EnvHeartbeatURL)
	if u == "" {
		if getenv(EnvHeartbeatMinutes) != "" {
			return nil, 0, fmt.Errorf("%w: %s without %s", ErrConfig, EnvHeartbeatMinutes, EnvHeartbeatURL)
		}
		return nil, 0, nil
	}
	h, err := NewHeartbeat(u)
	if err != nil {
		return nil, 0, err
	}
	var every time.Duration
	if m := getenv(EnvHeartbeatMinutes); m != "" {
		n, err := strconv.Atoi(m)
		if err != nil || n < 1 || n > 1440 {
			return nil, 0, fmt.Errorf("%w: %s must be 1 to 1440", ErrConfig, EnvHeartbeatMinutes)
		}
		every = time.Duration(n) * time.Minute
	}
	return h, every, nil
}

// ChannelsFromEnv builds the channels whose variables are set. A channel
// half configured is an error (the message never holds a secret).
func ChannelsFromEnv(getenv func(string) string, now func() time.Time) (map[string]Channel, error) {
	out := map[string]Channel{}
	if u, s := getenv(EnvWebhookURL), getenv(EnvWebhookSecret); u != "" || s != "" {
		w, err := NewWebhook(u, s, now)
		if err != nil {
			return nil, err
		}
		out[ChannelWebhook] = w
	}
	if u := getenv(EnvChatURL); u != "" {
		c, err := NewChat(u)
		if err != nil {
			return nil, err
		}
		out[ChannelChat] = c
	}
	if k := getenv(EnvOnCallKey); k != "" {
		o, err := NewOnCall(k)
		if err != nil {
			return nil, err
		}
		out[ChannelOnCall] = o
	}
	if a := getenv(EnvSMTPAddr); a != "" || getenv(EnvMailTo) != "" {
		e, err := NewEmail(a, getenv(EnvSMTPUser), getenv(EnvSMTPPassword), getenv(EnvMailFrom), getenv(EnvMailTo), now)
		if err != nil {
			return nil, err
		}
		switch getenv(EnvSMTPTLS) {
		case "":
		case "implicit":
			e.implicit = true
		case "starttls":
			if e.implicitTLS() {
				return nil, fmt.Errorf("%w: email: port 465 speaks implicit TLS, not STARTTLS", ErrConfig)
			}
		default:
			return nil, fmt.Errorf("%w: email: %s must be implicit or starttls", ErrConfig, EnvSMTPTLS)
		}
		out[ChannelEmail] = e
	}
	if err := moreChannelsFromEnv(getenv, out); err != nil {
		return nil, err
	}
	if getenv(EnvSimulate) == "1" {
		out[ChannelSimulated] = &Simulated{}
	}
	return out, nil
}
