// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package notify

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"unicode/utf8"
)

// More channel names (Microsoft Teams, Telegram, SMS).
const (
	ChannelTeams    = "teams"
	ChannelTelegram = "telegram"
	ChannelSMS      = "sms"
)

// Environment variables of these channels (secrets: never journaled nor
// shown).
const (
	EnvTeamsURL        = "GHOST_BLUE_NOTIFY_TEAMS_URL"        // Teams Workflows (Power Automate) webhook URL
	EnvTelegramToken   = "GHOST_BLUE_NOTIFY_TELEGRAM_TOKEN"   // bot token from @BotFather
	EnvTelegramChat    = "GHOST_BLUE_NOTIFY_TELEGRAM_CHAT"    // chat identifier (number, or @channel)
	EnvSMSTwilioSID    = "GHOST_BLUE_NOTIFY_SMS_TWILIO_SID"   // Twilio account SID
	EnvSMSTwilioToken  = "GHOST_BLUE_NOTIFY_SMS_TWILIO_TOKEN" // Twilio auth token
	EnvSMSFrom         = "GHOST_BLUE_NOTIFY_SMS_FROM"         // sender number (E.164)
	EnvSMSTo           = "GHOST_BLUE_NOTIFY_SMS_TO"           // recipients (E.164, comma-separated)
	EnvSMSGatewayURL   = "GHOST_BLUE_NOTIFY_SMS_GATEWAY_URL"  // or: any HTTPS SMS gateway taking {"to","text"}
	EnvSMSGatewayToken = "GHOST_BLUE_NOTIFY_SMS_GATEWAY_TOKEN"
)

// shortText is the text of a short message (SMS, chat preview): severity,
// what happened, what to do; at most max runes.
func shortText(m Message, max int) string {
	p := m.plain()
	s := fmt.Sprintf("GHOST %s (%s) : %s", severityFR(m.Severity), m.Org, p.What)
	if p.Action != "" {
		s += " Que faire : " + p.Action
	}
	if m.Link != "" {
		s += " " + m.Link
	}
	s = oneLine(s)
	if utf8.RuneCountInString(s) <= max {
		return s
	}
	r := []rune(s)
	return string(r[:max-1]) + "…"
}

// Teams posts an Adaptive Card to a Microsoft Teams "Workflows" webhook
// (the replacement of the retired Office 365 connectors). The URL is the
// secret. Text is sent as plain TextBlocks: Adaptive Cards render a
// Markdown subset, so the observed values are escaped.
type Teams struct {
	url    string
	client *http.Client
}

// NewTeams checks the URL.
func NewTeams(rawURL string) (*Teams, error) {
	u, err := checkURL(rawURL)
	if err != nil {
		return nil, fmt.Errorf("%w: teams: %v", ErrConfig, err)
	}
	return &Teams{url: u.String(), client: newClient(nil)}, nil
}

func (*Teams) Name() string { return ChannelTeams }

var mdEscape = strings.NewReplacer(`\`, `\\`, "*", `\*`, "_", `\_`, "[", `\[`, "]", `\]`, "<", "&lt;", ">", "&gt;", "`", "\\`")

func (t *Teams) Send(ctx context.Context, m Message) error {
	block := func(text string, extra map[string]any) map[string]any {
		b := map[string]any{"type": "TextBlock", "text": mdEscape.Replace(oneLine(text)), "wrap": true}
		for k, v := range extra {
			b[k] = v
		}
		return b
	}
	color := "Warning"
	if s := strings.ToLower(m.Severity); s == "high" || s == "critical" {
		color = "Attention"
	}
	p := m.plain()
	head := "GHOST — risque " + severityFR(m.Severity)
	if p.Urgency != "" {
		head += ", à traiter " + p.Urgency
	}
	body := []any{block(head, map[string]any{"weight": "Bolder", "size": "Medium", "color": color}),
		block("Ce qui s'est passé : "+p.What, nil)}
	if p.Consequence != "" {
		body = append(body, block("Pourquoi c'est important : "+p.Consequence, nil))
	}
	if p.Action != "" {
		body = append(body, block("Que faire : "+p.Action, nil))
	}
	body = append(body,
		block(fmt.Sprintf("Organisation %s — %d évènement(s) — règle %s — alerte %s", m.Org, m.Count, m.Rule, m.Alert), map[string]any{"isSubtle": true, "size": "Small"}))
	card := map[string]any{
		"type": "message",
		"attachments": []any{map[string]any{
			"contentType": "application/vnd.microsoft.card.adaptive",
			"content": map[string]any{
				"$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
				"type":    "AdaptiveCard", "version": "1.4", "body": body,
			},
		}},
	}
	b, _ := json.Marshal(card)
	return post(ctx, t.client, t.url, b, nil)
}

// Telegram sends through the Bot API (sendMessage). The token is the
// secret; it is part of the URL path, which is therefore never printed.
type Telegram struct {
	endpoint string
	chat     string
	client   *http.Client
}

var (
	telegramTokenRE = regexp.MustCompile(`^[0-9]{5,16}:[A-Za-z0-9_-]{30,64}$`)
	telegramChatRE  = regexp.MustCompile(`^(-?[0-9]{1,20}|@[A-Za-z][A-Za-z0-9_]{4,31})$`)
)

// TelegramAPI is the Bot API base.
const TelegramAPI = "https://api.telegram.org"

// NewTelegram checks the token and the chat.
func NewTelegram(token, chat string) (*Telegram, error) {
	if !telegramTokenRE.MatchString(token) {
		return nil, fmt.Errorf("%w: telegram: invalid bot token", ErrConfig)
	}
	if !telegramChatRE.MatchString(chat) {
		return nil, fmt.Errorf("%w: telegram: invalid chat identifier", ErrConfig)
	}
	return &Telegram{endpoint: TelegramAPI + "/bot" + token + "/sendMessage", chat: chat, client: newClient(nil)}, nil
}

func (*Telegram) Name() string { return ChannelTelegram }

func (t *Telegram) Send(ctx context.Context, m Message) error {
	// Plain text (no parse_mode): nothing in the message can be read as
	// markup or a link preview.
	b, _ := json.Marshal(map[string]any{"chat_id": t.chat, "text": m.Body(), "disable_web_page_preview": true})
	return post(ctx, t.client, t.endpoint, b, nil)
}

// SMS sends a short text, either through Twilio's Messages API or through
// any HTTPS gateway that takes {"to": "+33…", "text": "…"} with a bearer
// token (OVHcloud, Vonage, a carrier's API behind a small relay…).
type SMS struct {
	twilioSID, twilioToken string
	from                   string
	to                     []string
	gateway, gatewayToken  string
	twilioBase             string
	client                 *http.Client
}

var e164RE = regexp.MustCompile(`^\+[1-9][0-9]{6,14}$`)

// MaxSMS bounds the text of one SMS (two concatenated segments).
const MaxSMS = 300

// NewSMS checks the configuration: Twilio (SID, token, from) or a gateway
// (URL and token), and at least one E.164 recipient (at most 10).
func NewSMS(sid, token, from, to, gateway, gatewayToken string) (*SMS, error) {
	s := &SMS{twilioSID: sid, twilioToken: token, from: from, gateway: gateway, gatewayToken: gatewayToken,
		twilioBase: "https://api.twilio.com", client: newClient(nil)}
	for _, n := range strings.Split(to, ",") {
		n = strings.TrimSpace(n)
		if !e164RE.MatchString(n) {
			return nil, fmt.Errorf("%w: sms: recipients must be E.164 numbers (+33612345678)", ErrConfig)
		}
		s.to = append(s.to, n)
	}
	if len(s.to) > 10 {
		return nil, fmt.Errorf("%w: sms: at most 10 recipients", ErrConfig)
	}
	switch {
	case gateway != "" && sid == "":
		u, err := checkURL(gateway)
		if err != nil {
			return nil, fmt.Errorf("%w: sms gateway: %v", ErrConfig, err)
		}
		if len(gatewayToken) < 16 {
			return nil, fmt.Errorf("%w: sms gateway: a token of at least 16 characters is required", ErrConfig)
		}
		s.gateway = u.String()
	case gateway == "" && sid != "":
		if !regexp.MustCompile(`^AC[0-9a-f]{32}$`).MatchString(sid) || len(token) < 32 || !e164RE.MatchString(from) {
			return nil, fmt.Errorf("%w: sms: Twilio needs a valid account SID, auth token and E.164 sender", ErrConfig)
		}
	default:
		return nil, fmt.Errorf("%w: sms: configure either Twilio or a gateway, not both", ErrConfig)
	}
	return s, nil
}

func (*SMS) Name() string { return ChannelSMS }

func (s *SMS) Send(ctx context.Context, m Message) error {
	text := shortText(m, MaxSMS)
	for _, to := range s.to {
		var err error
		if s.gateway != "" {
			b, _ := json.Marshal(map[string]string{"to": to, "text": text})
			err = post(ctx, s.client, s.gateway, b, map[string]string{"Authorization": "Bearer " + s.gatewayToken})
		} else {
			err = s.twilio(ctx, to, text)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func (s *SMS) twilio(ctx context.Context, to, text string) error {
	form := url.Values{"To": {to}, "From": {s.from}, "Body": {text}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		s.twilioBase+"/2010-04-01/Accounts/"+s.twilioSID+"/Messages.json", strings.NewReader(form.Encode()))
	if err != nil {
		return fmt.Errorf("%w: request", ErrSend)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(s.twilioSID, s.twilioToken)
	resp, err := s.client.Do(req)
	if err != nil {
		return fmt.Errorf("%w: connection failed", ErrSend)
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("%w: status %d", ErrSend, resp.StatusCode)
	}
	return nil
}

// moreChannelsFromEnv adds the Teams, Telegram and SMS channels whose
// variables are set; a channel half configured is an error.
func moreChannelsFromEnv(getenv func(string) string, out map[string]Channel) error {
	if u := getenv(EnvTeamsURL); u != "" {
		c, err := NewTeams(u)
		if err != nil {
			return err
		}
		out[ChannelTeams] = c
	}
	if tok, chat := getenv(EnvTelegramToken), getenv(EnvTelegramChat); tok != "" || chat != "" {
		c, err := NewTelegram(tok, chat)
		if err != nil {
			return err
		}
		out[ChannelTelegram] = c
	}
	sid, gw, to := getenv(EnvSMSTwilioSID), getenv(EnvSMSGatewayURL), getenv(EnvSMSTo)
	if sid != "" || gw != "" || to != "" {
		c, err := NewSMS(sid, getenv(EnvSMSTwilioToken), getenv(EnvSMSFrom), to, gw, getenv(EnvSMSGatewayToken))
		if err != nil {
			return err
		}
		out[ChannelSMS] = c
	}
	return nil
}
