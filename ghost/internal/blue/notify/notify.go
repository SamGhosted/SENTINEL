// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package notify delivers journaled alerts of the blue module to the
// people on duty (palier D8): a signed webhook, a chat channel (incoming
// webhook in the Slack format), an on-call service (PagerDuty Events API
// v2) and e-mail (SMTP with STARTTLS).
//
// Rules:
//   - an alert is notified only once journaled (the notifier is a
//     detect.Emitter, called after the ledger entry);
//   - minimal content: identifier, rule, title, severity, organization,
//     ATT&CK techniques, count, times; the entity value (an address, an
//     account) only for a route that asks for it;
//   - every secret (webhook URLs, keys, SMTP password) comes from the
//     environment, never from world.json, and never appears in an error or
//     the ledger;
//   - controlled degradation: Emit never blocks the detection; deliveries
//     go through a bounded queue per channel, are retried with backoff, and
//     what is dropped or fails for good is counted and reported (status,
//     and one ledger entry per failure, through the journal given);
//   - a simulated channel records instead of sending (tests, laboratory).
package notify

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/detect"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
)

// Message is what a channel sends for one alert.
type Message struct {
	Alert     string       `json:"alert"`
	Rule      string       `json:"rule"`
	Title     string       `json:"title"`
	Severity  string       `json:"severity"`
	Org       string       `json:"org"`
	Attack    []string     `json:"attack,omitempty"`
	Count     int          `json:"count"`
	FirstSeen time.Time    `json:"first_seen"`
	LastSeen  time.Time    `json:"last_seen"`
	Entity    *monitor.Key `json:"entity,omitempty"` // only for routes with include_entity
	// Explain is the plain-language explanation of the rule, for a person
	// who is not a security specialist (AUD-05).
	Explain Plain `json:"explain"`
	// HeldBefore counts the alerts of the same rule and organization held
	// back by the route's quiet window since the previous message.
	HeldBefore int `json:"held_before,omitempty"`
	// Link opens the alert in the console (E9), when it is configured.
	Link string `json:"link,omitempty"`
}

// link is the console address of an alert ("" without a console URL).
func (n *Notifier) link(alert string) string {
	if n.cfg.ConsoleURL == "" || alert == "" {
		return ""
	}
	return n.cfg.ConsoleURL + "/#/alertes/" + url.PathEscape(alert)
}

// plain is the explanation shown to people. The messages that do not come
// from a detection rule (console notices: emergency access, remediation,
// monthly report, bases, deadlines, exposure, escalation, heartbeat) carry
// no explanation but a title: it stands for "what happened", so that no
// subject or text is ever empty (C12: an alert e-mail had the subject
// "[GHOST ÉLEVÉ]  (Labo …)").
func (m Message) plain() Plain {
	p := m.Explain
	if strings.TrimSpace(p.What) == "" {
		switch {
		case strings.TrimSpace(m.Title) != "":
			p.What = m.Title
		case m.Rule != "":
			p.What = "Notification GHOST (" + m.Rule + ")."
		default:
			p.What = "Notification GHOST."
		}
	}
	return p
}

// Body is the multi-line, plain-language text of an e-mail or chat
// message: what happened, why it matters, what to do and how soon, then
// the technical reference for specialists.
func (m Message) Body() string {
	p := m.plain()
	var b strings.Builder
	if p.Urgency != "" {
		fmt.Fprintf(&b, "Niveau de risque : %s — à traiter %s\n\n", severityFR(m.Severity), p.Urgency)
	} else {
		fmt.Fprintf(&b, "Niveau de risque : %s\n\n", severityFR(m.Severity))
	}
	fmt.Fprintf(&b, "Ce qui s'est passé : %s\n", p.What)
	if p.Consequence != "" {
		fmt.Fprintf(&b, "Pourquoi c'est important : %s\n", p.Consequence)
	}
	if p.Action != "" {
		fmt.Fprintf(&b, "Que faire : %s\n", p.Action)
	}
	if m.Entity != nil {
		fmt.Fprintf(&b, "Concerné : %s %s\n", m.Entity.Kind, m.Entity.Value)
	}
	fmt.Fprintf(&b, "Organisation : %s — %d évènement(s) entre %s et %s (UTC)\n\n", m.Org, m.Count,
		m.FirstSeen.UTC().Format("2006-01-02 15:04"), m.LastSeen.UTC().Format("2006-01-02 15:04"))
	if m.HeldBefore > 0 {
		fmt.Fprintf(&b, "Alertes semblables regroupées depuis le message précédent : %d\n\n", m.HeldBefore)
	}
	if m.Link != "" {
		fmt.Fprintf(&b, "Voir dans la console : %s\n\n", m.Link)
	}
	fmt.Fprintf(&b, "Pour les spécialistes : %s", m.Text())
	return b.String()
}

// Text is a one-line summary for people.
func (m Message) Text() string {
	s := fmt.Sprintf("[GHOST %s] %s — %s (%s, %d évènement(s)) org %s, alerte %s", strings.ToUpper(m.Severity), m.Title, m.Rule,
		strings.Join(m.Attack, ","), m.Count, m.Org, m.Alert)
	if m.Entity != nil {
		s += fmt.Sprintf(" ; %s %s", m.Entity.Kind, m.Entity.Value)
	}
	return s
}

// Channel sends one message. It must honour ctx and never return a
// secret in its error.
type Channel interface {
	Name() string
	Send(ctx context.Context, m Message) error
}

// Route chooses which alerts a channel receives (world.json
// "blue.notify.routes").
type Route struct {
	Channel       string   `json:"channel"`                  // webhook, chat, oncall, email, simulated
	MinSeverity   string   `json:"min_severity,omitempty"`   // default medium
	Orgs          []string `json:"orgs,omitempty"`           // empty: every organization
	Rules         []string `json:"rules,omitempty"`          // empty: every rule
	IncludeEntity bool     `json:"include_entity,omitempty"` // add the entity value (personal data: think twice)
	// Fallback is the channel that receives the alert when this route's
	// channel fails for good (all attempts spent). Empty: none.
	Fallback string `json:"fallback,omitempty"`
	// QuietMinutes sends at most one message per rule and organization in
	// this window on this route (0: every alert); the others are counted
	// and reported in the next message (anti-flood, 0 to 1440).
	QuietMinutes int `json:"quiet_minutes,omitempty"`
	// Windows restrict the route to weekly time ranges (E9); empty: always.
	Windows []Window `json:"windows,omitempty"`
}

var (
	orgRE  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	ruleRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
)

// Channel names.
const (
	ChannelWebhook   = "webhook"
	ChannelChat      = "chat"
	ChannelOnCall    = "oncall"
	ChannelEmail     = "email"
	ChannelSimulated = "simulated"
)

type route struct {
	Route
	min  detect.Severity
	orgs map[string]bool
	rule map[string]bool
	wins []window
	// quiet: last message time and alerts held back, per rule and org.
	mu        sync.Mutex
	lastSent  map[string]time.Time
	heldCount map[string]int
}

// hold reports whether the alert falls in the route's quiet window; when it
// does not, it returns how many alerts were held back since the last one.
func (r *route) hold(a detect.Alert, now time.Time) (bool, int) {
	if r.QuietMinutes == 0 {
		return false, 0
	}
	k := a.Org + "\x00" + a.Rule
	r.mu.Lock()
	defer r.mu.Unlock()
	if t, ok := r.lastSent[k]; ok && now.Sub(t) < time.Duration(r.QuietMinutes)*time.Minute {
		r.heldCount[k]++
		return true, 0
	}
	n := r.heldCount[k]
	r.lastSent[k], r.heldCount[k] = now, 0
	return false, n
}

func (r *route) matches(a detect.Alert, now time.Time) bool {
	return a.Severity >= r.min && (len(r.orgs) == 0 || r.orgs[a.Org]) && (len(r.rule) == 0 || r.rule[a.Rule]) && inside(r.wins, now)
}

// Config configures a Notifier.
type Config struct {
	Routes   []Route
	Channels map[string]Channel // by name; every route's channel must be there
	// Journal records a delivery that failed for good or was dropped (no
	// secret, no content: channel, alert, reason). It may be slow: it runs
	// on the delivery goroutines.
	Journal monitor.JournalFunc
	// QueueLen bounds the messages waiting per channel (default 1000).
	QueueLen int
	// Attempts per message (default 3) and the first backoff (default 2 s,
	// doubled each time).
	Attempts int
	Backoff  time.Duration
	// Timeout of one attempt (default 15 s).
	Timeout time.Duration
	// Clock for the quiet windows (default time.Now).
	Clock func() time.Time
	// Location is the time zone of the route windows (default UTC).
	Location *time.Location
	// ConsoleURL, when set (https), adds to every message a link to the
	// alert in the console: a summary goes out, the details stay inside.
	ConsoleURL string
	// QueueDir, when set, keeps the messages not yet delivered on disk
	// (SpoolFile): after a restart they are sent again. Empty: memory only.
	QueueDir string
	// Heartbeat, when set, is called every HeartbeatEvery (default 5 min)
	// while GHOST runs: an outside "dead man's switch" service raises the
	// alarm when the pings stop, the only way to learn that GHOST itself is
	// down (AUD-10). Its failures are counted, never fatal.
	Heartbeat      Channel
	HeartbeatEvery time.Duration
}

// Stats of one channel.
type Stats struct {
	Channel   string `json:"channel"`
	Queued    int    `json:"queued"`
	Sent      uint64 `json:"sent"`
	Retried   uint64 `json:"retried"`
	Failed    uint64 `json:"failed"`   // given up after every attempt
	Dropped   uint64 `json:"dropped"`  // queue full
	Held      uint64 `json:"held"`     // held back by a quiet window
	Fallback  uint64 `json:"fallback"` // failed here, handed to the fallback channel
	LastError string `json:"last_error,omitempty"`
}

type worker struct {
	ch    Channel
	q     chan delivery
	sent  atomic.Uint64
	retry atomic.Uint64
	fail  atomic.Uint64
	drop  atomic.Uint64
	held  atomic.Uint64
	fback atomic.Uint64
	mu    sync.Mutex
	last  string
}

// Notifier is a detect.Emitter.
type Notifier struct {
	cfg     Config
	routes  []*route
	workers map[string]*worker
	wg      sync.WaitGroup
	cancel  context.CancelFunc
	sleep   func(ctx context.Context, d time.Duration) error
	// heartbeat counts the pings to the outside supervisor; nil if none.
	heartbeat *worker
	// spool keeps the undelivered messages on disk; nil without QueueDir.
	spool *spool
}

// ErrConfig refuses a configuration.
var ErrConfig = errors.New("notify: invalid configuration")

// New checks the routes and starts one delivery goroutine per channel used.
func New(cfg Config) (*Notifier, error) {
	if cfg.Journal == nil {
		return nil, fmt.Errorf("%w: a journal is required", ErrConfig)
	}
	if cfg.QueueLen == 0 {
		cfg.QueueLen = 1000
	}
	if cfg.Attempts == 0 {
		cfg.Attempts = 3
	}
	if cfg.Backoff == 0 {
		cfg.Backoff = 2 * time.Second
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = 15 * time.Second
	}
	if cfg.QueueLen < 1 || cfg.QueueLen > 100_000 || cfg.Attempts < 1 || cfg.Attempts > 10 || len(cfg.Routes) > 64 {
		return nil, fmt.Errorf("%w: bounds", ErrConfig)
	}
	if cfg.Clock == nil {
		cfg.Clock = time.Now
	}
	if cfg.Location == nil {
		cfg.Location = time.UTC
	}
	if cfg.ConsoleURL != "" {
		u, err := checkURL(cfg.ConsoleURL)
		if err != nil || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
			return nil, fmt.Errorf("%w: console URL: https, without query or credentials", ErrConfig)
		}
		cfg.ConsoleURL = strings.TrimRight(cfg.ConsoleURL, "/")
	}
	n := &Notifier{cfg: cfg, workers: map[string]*worker{}, sleep: sleepCtx}
	for i, r := range cfg.Routes {
		_, ok := cfg.Channels[r.Channel]
		if !ok {
			return nil, fmt.Errorf("%w: route %d: channel %q is not configured (see .env.example)", ErrConfig, i+1, r.Channel)
		}
		if r.QuietMinutes < 0 || r.QuietMinutes > 1440 {
			return nil, fmt.Errorf("%w: route %d: quiet_minutes must be 0 to 1440", ErrConfig, i+1)
		}
		if r.Fallback != "" {
			if r.Fallback == r.Channel {
				return nil, fmt.Errorf("%w: route %d: the fallback must be another channel", ErrConfig, i+1)
			}
			if _, ok := cfg.Channels[r.Fallback]; !ok {
				return nil, fmt.Errorf("%w: route %d: fallback channel %q is not configured (see .env.example)", ErrConfig, i+1, r.Fallback)
			}
		}
		rt := &route{Route: r, min: detect.SevMedium, orgs: map[string]bool{}, rule: map[string]bool{},
			lastSent: map[string]time.Time{}, heldCount: map[string]int{}}
		if r.MinSeverity != "" {
			sev, err := detect.ParseSeverity(r.MinSeverity)
			if err != nil {
				return nil, fmt.Errorf("%w: route %d: %v", ErrConfig, i+1, err)
			}
			rt.min = sev
		}
		wins, err := parseWindows(r.Windows)
		if err != nil {
			return nil, fmt.Errorf("%w: route %d: %v", ErrConfig, i+1, err)
		}
		rt.wins = wins
		for _, o := range r.Orgs {
			if !orgRE.MatchString(o) {
				return nil, fmt.Errorf("%w: route %d: invalid organization %q", ErrConfig, i+1, o)
			}
			rt.orgs[o] = true
		}
		for _, x := range r.Rules {
			if !ruleRE.MatchString(x) {
				return nil, fmt.Errorf("%w: route %d: invalid rule %q", ErrConfig, i+1, x)
			}
			rt.rule[x] = true
		}
		n.routes = append(n.routes, rt)
		for _, name := range []string{r.Channel, r.Fallback} {
			if name == "" {
				continue
			}
			if _, ok := n.workers[name]; !ok {
				n.workers[name] = &worker{ch: cfg.Channels[name], q: make(chan delivery, cfg.QueueLen)}
			}
		}
	}
	if cfg.QueueDir != "" {
		sp, pending, err := openSpool(cfg.QueueDir)
		if err != nil {
			return nil, fmt.Errorf("%w: notification spool: %v", ErrConfig, err)
		}
		n.spool = sp
		replayed := 0
		for _, r := range pending {
			w, ok := n.workers[r.Channel]
			if !ok {
				sp.done(r.ID) // the channel is no longer configured
				continue
			}
			select {
			case w.q <- delivery{m: *r.Msg, fallback: r.Fallback, id: r.ID}:
				replayed++
			default:
				// Stays in the spool for the next start.
			}
		}
		if replayed > 0 {
			_ = cfg.Journal(context.Background(), "blue.notify.replayed", "", "ghost.blue.notify", map[string]string{"messages": fmt.Sprint(replayed)})
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	n.cancel = cancel
	for _, w := range n.workers {
		n.wg.Add(1)
		go n.run(ctx, w)
	}
	if cfg.Heartbeat != nil {
		every := cfg.HeartbeatEvery
		if every == 0 {
			every = 5 * time.Minute
		}
		if every < time.Minute || every > 24*time.Hour {
			cancel()
			return nil, fmt.Errorf("%w: heartbeat interval must be 1 min to 24 h", ErrConfig)
		}
		hb := &worker{ch: cfg.Heartbeat}
		n.heartbeat = hb
		n.wg.Add(1)
		go func() {
			defer n.wg.Done()
			t := time.NewTicker(every)
			defer t.Stop()
			for {
				actx, c := context.WithTimeout(ctx, cfg.Timeout)
				if err := hb.ch.Send(actx, Message{Alert: "heartbeat", Rule: "ghost.heartbeat", Severity: "info"}); err != nil {
					hb.fail.Add(1)
					hb.mu.Lock()
					hb.last = truncate(err.Error())
					hb.mu.Unlock()
				} else {
					hb.sent.Add(1)
				}
				c()
				select {
				case <-ctx.Done():
					return
				case <-t.C:
				}
			}
		}()
	}
	return n, nil
}

// Emit queues the alert for every matching route; it never blocks. A full
// queue drops and counts (the alert is in the ledger and the alert store
// all the same).
func (n *Notifier) Emit(_ context.Context, a detect.Alert) error {
	var dropped []string
	now := n.cfg.Clock().In(n.cfg.Location)
	for _, r := range n.routes {
		if !r.matches(a, now) {
			continue
		}
		m := Message{Alert: a.ID, Rule: a.Rule, Title: a.Title, Severity: a.Severity.String(), Org: a.Org,
			Attack: append([]string(nil), a.Attack...), Count: a.Count, FirstSeen: a.FirstSeen, LastSeen: a.LastSeen,
			Explain: Explain(a.Rule), Link: n.link(a.ID)}
		if r.IncludeEntity {
			e := a.Entity
			m.Entity = &e
		}
		w := n.workers[r.Channel]
		held, before := r.hold(a, n.cfg.Clock())
		if held {
			w.held.Add(1)
			continue
		}
		m.HeldBefore = before
		var id uint64
		if n.spool != nil {
			var err error
			if id, err = n.spool.queue(r.Channel, r.Fallback, m); err != nil {
				// Not on disk: still sent from memory, but say so.
				_ = n.cfg.Journal(context.Background(), "blue.notify.spool_failed", "", "ghost.blue.notify", map[string]string{"alert": a.ID})
				id = 0
			}
		}
		select {
		case w.q <- delivery{m: m, fallback: r.Fallback, id: id}:
		default:
			w.drop.Add(1)
			dropped = append(dropped, r.Channel)
		}
	}
	if len(dropped) > 0 {
		return fmt.Errorf("notify: queue full for %s: alert %s not notified", strings.Join(dropped, ","), a.ID)
	}
	return nil
}

func (n *Notifier) run(ctx context.Context, w *worker) {
	defer n.wg.Done()
	for {
		select {
		case <-ctx.Done():
			return
		case d := <-w.q:
			n.deliver(ctx, w, d)
		}
	}
}

// delivery is one queued message and where it goes if it fails for good.
type delivery struct {
	m        Message
	fallback string
	id       uint64 // spool identifier (0: not spooled)
}

func (n *Notifier) deliver(ctx context.Context, w *worker, d delivery) {
	m := d.m
	backoff := n.cfg.Backoff
	var err error
	for attempt := 1; attempt <= n.cfg.Attempts; attempt++ {
		actx, cancel := context.WithTimeout(ctx, n.cfg.Timeout)
		err = w.ch.Send(actx, m)
		cancel()
		if err == nil {
			w.sent.Add(1)
			// The ledger is the history of what was notified, to whom
			// (channel) and when: no content, no secret.
			_ = n.cfg.Journal(ctx, "blue.notify.delivered", "", "ghost.blue.notify", map[string]string{
				"channel": w.ch.Name(), "alert": m.Alert, "attempts": fmt.Sprint(attempt)})
			if n.spool != nil {
				n.spool.done(d.id)
			}
			return
		}
		if ctx.Err() != nil {
			return // stopping: the message stays in the spool for the next start
		}
		if attempt < n.cfg.Attempts {
			w.retry.Add(1)
			if n.sleep(ctx, backoff) != nil {
				return
			}
			backoff *= 2
		}
	}
	w.fail.Add(1)
	msg := truncate(err.Error())
	w.mu.Lock()
	w.last = msg
	w.mu.Unlock()
	fb := ""
	if d.fallback != "" {
		fb = d.fallback
	}
	_ = n.cfg.Journal(ctx, "blue.notify.failed", "", "ghost.blue.notify", map[string]string{
		"channel": w.ch.Name(), "alert": m.Alert, "reason": msg, "fallback": fb})
	if fb == "" {
		if n.spool != nil {
			n.spool.done(d.id)
		}
		return
	}
	fw := n.workers[fb]
	var fid uint64
	if n.spool != nil {
		fid, _ = n.spool.queue(fb, "", m) // queued under the fallback first,
		n.spool.done(d.id)                // then closed here
	}
	select {
	case fw.q <- delivery{m: m, id: fid}: // no fallback of the fallback
		w.fback.Add(1)
	default:
		fw.drop.Add(1)
	}
}

// Stats returns the counters per channel, by name.
func (n *Notifier) Stats() []Stats {
	var out []Stats
	for name, w := range n.workers {
		w.mu.Lock()
		last := w.last
		w.mu.Unlock()
		out = append(out, Stats{Channel: name, Queued: len(w.q), Sent: w.sent.Load(), Retried: w.retry.Load(),
			Failed: w.fail.Load(), Dropped: w.drop.Load(), Held: w.held.Load(), Fallback: w.fback.Load(), LastError: last})
	}
	if hb := n.heartbeat; hb != nil {
		hb.mu.Lock()
		last := hb.last
		hb.mu.Unlock()
		out = append(out, Stats{Channel: "heartbeat", Sent: hb.sent.Load(), Failed: hb.fail.Load(), LastError: last})
	}
	sortStats(out)
	return out
}

func sortStats(s []Stats) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j].Channel < s[j-1].Channel; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}

// Close stops the deliveries (messages still queued are not sent).
func (n *Notifier) Close() {
	n.cancel()
	n.wg.Wait()
	if n.spool != nil {
		n.spool.close()
	}
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func truncate(s string) string {
	if len(s) > 200 {
		return strings.ToValidUTF8(s[:200], "") + "…"
	}
	return s
}

// Broadcast queues a message for every channel of the notifier, whatever
// the routes (E17: an analyst's escalation to the client). It never
// blocks; a full queue drops and counts.
func (n *Notifier) Broadcast(m Message) {
	for _, w := range n.workers {
		select {
		case w.q <- delivery{m: m}:
		default:
			w.drop.Add(1)
		}
	}
}
