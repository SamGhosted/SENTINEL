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
}

func (r route) matches(a detect.Alert) bool {
	return a.Severity >= r.min && (len(r.orgs) == 0 || r.orgs[a.Org]) && (len(r.rule) == 0 || r.rule[a.Rule])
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
}

// Stats of one channel.
type Stats struct {
	Channel   string `json:"channel"`
	Queued    int    `json:"queued"`
	Sent      uint64 `json:"sent"`
	Retried   uint64 `json:"retried"`
	Failed    uint64 `json:"failed"`  // given up after every attempt
	Dropped   uint64 `json:"dropped"` // queue full
	LastError string `json:"last_error,omitempty"`
}

type worker struct {
	ch    Channel
	q     chan Message
	sent  atomic.Uint64
	retry atomic.Uint64
	fail  atomic.Uint64
	drop  atomic.Uint64
	mu    sync.Mutex
	last  string
}

// Notifier is a detect.Emitter.
type Notifier struct {
	cfg     Config
	routes  []route
	workers map[string]*worker
	wg      sync.WaitGroup
	cancel  context.CancelFunc
	sleep   func(ctx context.Context, d time.Duration) error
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
	n := &Notifier{cfg: cfg, workers: map[string]*worker{}, sleep: sleepCtx}
	for i, r := range cfg.Routes {
		ch, ok := cfg.Channels[r.Channel]
		if !ok {
			return nil, fmt.Errorf("%w: route %d: channel %q is not configured (see .env.example)", ErrConfig, i+1, r.Channel)
		}
		rt := route{Route: r, min: detect.SevMedium, orgs: map[string]bool{}, rule: map[string]bool{}}
		if r.MinSeverity != "" {
			sev, err := detect.ParseSeverity(r.MinSeverity)
			if err != nil {
				return nil, fmt.Errorf("%w: route %d: %v", ErrConfig, i+1, err)
			}
			rt.min = sev
		}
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
		if _, ok := n.workers[r.Channel]; !ok {
			n.workers[r.Channel] = &worker{ch: ch, q: make(chan Message, cfg.QueueLen)}
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	n.cancel = cancel
	for _, w := range n.workers {
		n.wg.Add(1)
		go n.run(ctx, w)
	}
	return n, nil
}

// Emit queues the alert for every matching route; it never blocks. A full
// queue drops and counts (the alert is in the ledger and the alert store
// all the same).
func (n *Notifier) Emit(_ context.Context, a detect.Alert) error {
	var dropped []string
	for _, r := range n.routes {
		if !r.matches(a) {
			continue
		}
		m := Message{Alert: a.ID, Rule: a.Rule, Title: a.Title, Severity: a.Severity.String(), Org: a.Org,
			Attack: append([]string(nil), a.Attack...), Count: a.Count, FirstSeen: a.FirstSeen, LastSeen: a.LastSeen}
		if r.IncludeEntity {
			e := a.Entity
			m.Entity = &e
		}
		w := n.workers[r.Channel]
		select {
		case w.q <- m:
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
		case m := <-w.q:
			n.deliver(ctx, w, m)
		}
	}
}

func (n *Notifier) deliver(ctx context.Context, w *worker, m Message) {
	backoff := n.cfg.Backoff
	var err error
	for attempt := 1; attempt <= n.cfg.Attempts; attempt++ {
		actx, cancel := context.WithTimeout(ctx, n.cfg.Timeout)
		err = w.ch.Send(actx, m)
		cancel()
		if err == nil {
			w.sent.Add(1)
			return
		}
		if ctx.Err() != nil {
			return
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
	_ = n.cfg.Journal(ctx, "blue.notify.failed", "", "ghost.blue.notify", map[string]string{
		"channel": w.ch.Name(), "alert": m.Alert, "reason": msg})
}

// Stats returns the counters per channel, by name.
func (n *Notifier) Stats() []Stats {
	var out []Stats
	for name, w := range n.workers {
		w.mu.Lock()
		last := w.last
		w.mu.Unlock()
		out = append(out, Stats{Channel: name, Queued: len(w.q), Sent: w.sent.Load(), Retried: w.retry.Load(),
			Failed: w.fail.Load(), Dropped: w.drop.Load(), LastError: last})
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
