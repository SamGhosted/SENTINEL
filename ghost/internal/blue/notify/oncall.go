// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package notify

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/detect"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
)

// On-call duty (E9): an alert serious enough pages the first person of the
// on-call chain in force (by e-mail and SMS, to that person only); if
// nobody acknowledges it within the delay, the next person of the chain is
// paged, and so on. Every page and every acknowledgement is journaled.

// Person is someone on the rota. Their address and number are personal
// data: they stay in the instance and are never journaled.
type Person struct {
	ID    string `json:"id"`              // the identity they acknowledge with (-as)
	Name  string `json:"name"`            // shown to the others
	Email string `json:"email,omitempty"` // bare address
	Phone string `json:"phone,omitempty"` // E.164
}

// Shift gives the chain of a weekly time range.
type Shift struct {
	Window
	Chain []string `json:"chain"` // person IDs, in escalation order
}

// Rota is the on-call schedule (world.json blue.oncall, or set from the
// console).
type Rota struct {
	People  []Person `json:"people"`
	Shifts  []Shift  `json:"shifts,omitempty"`
	Default []string `json:"default"` // chain outside every shift
	// AckMinutes is the delay before the next person is paged (default
	// 15, 1 to 240).
	AckMinutes int `json:"ack_minutes,omitempty"`
	// MinSeverity pages from this severity (default high).
	MinSeverity string `json:"min_severity,omitempty"`
	// Timezone of the shifts (IANA name; default: the escalator's).
	Timezone string `json:"timezone,omitempty"`
}

var personIDRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@-]{0,63}$`)

// rota is a checked Rota.
type rota struct {
	Rota
	people map[string]Person
	shifts []shiftRule
	min    detect.Severity
	ack    time.Duration
	loc    *time.Location // nil: the escalator's
}

type shiftRule struct {
	wins  []window
	chain []string
}

// CheckRota validates a rota.
func CheckRota(r Rota) error { _, err := parseRota(r); return err }

func parseRota(r Rota) (*rota, error) {
	if len(r.People) == 0 || len(r.People) > 100 || len(r.Default) == 0 || len(r.Shifts) > 32 {
		return nil, fmt.Errorf("%w: oncall: people (1 to 100) and a default chain are required", ErrConfig)
	}
	out := &rota{Rota: r, people: map[string]Person{}, min: detect.SevHigh, ack: 15 * time.Minute}
	for _, p := range r.People {
		if !personIDRE.MatchString(p.ID) || len(p.Name) > 80 || strings.ContainsAny(p.Name, "\r\n") {
			return nil, fmt.Errorf("%w: oncall: invalid person %q", ErrConfig, p.ID)
		}
		if _, dup := out.people[p.ID]; dup {
			return nil, fmt.Errorf("%w: oncall: person %q twice", ErrConfig, p.ID)
		}
		if p.Email == "" && p.Phone == "" {
			return nil, fmt.Errorf("%w: oncall: %s needs an e-mail address or a phone number", ErrConfig, p.ID)
		}
		if p.Email != "" {
			if _, err := address(p.Email); err != nil {
				return nil, fmt.Errorf("%w: oncall: %s: e-mail: %v", ErrConfig, p.ID, err)
			}
		}
		if p.Phone != "" && !e164RE.MatchString(p.Phone) {
			return nil, fmt.Errorf("%w: oncall: %s: the phone number must be E.164 (+33612345678)", ErrConfig, p.ID)
		}
		out.people[p.ID] = p
	}
	chain := func(c []string) error {
		if len(c) == 0 || len(c) > 10 {
			return errors.New("a chain holds 1 to 10 people")
		}
		for _, id := range c {
			if _, ok := out.people[id]; !ok {
				return fmt.Errorf("unknown person %q", id)
			}
		}
		return nil
	}
	if err := chain(r.Default); err != nil {
		return nil, fmt.Errorf("%w: oncall: default chain: %v", ErrConfig, err)
	}
	for i, s := range r.Shifts {
		wins, err := parseWindows([]Window{s.Window})
		if err != nil {
			return nil, fmt.Errorf("%w: oncall: shift %d: %v", ErrConfig, i+1, err)
		}
		if err := chain(s.Chain); err != nil {
			return nil, fmt.Errorf("%w: oncall: shift %d: %v", ErrConfig, i+1, err)
		}
		out.shifts = append(out.shifts, shiftRule{wins: wins, chain: s.Chain})
	}
	if r.AckMinutes != 0 {
		if r.AckMinutes < 1 || r.AckMinutes > 240 {
			return nil, fmt.Errorf("%w: oncall: ack_minutes must be 1 to 240", ErrConfig)
		}
		out.ack = time.Duration(r.AckMinutes) * time.Minute
	}
	if r.Timezone != "" {
		l, err := LoadZone(r.Timezone)
		if err != nil {
			return nil, fmt.Errorf("%w: oncall: %v", ErrConfig, err)
		}
		out.loc = l
	}
	if r.MinSeverity != "" {
		sev, err := detect.ParseSeverity(r.MinSeverity)
		if err != nil {
			return nil, fmt.Errorf("%w: oncall: %v", ErrConfig, err)
		}
		out.min = sev
	}
	return out, nil
}

// chainAt is the chain in force at t (the first matching shift).
func (r *rota) chainAt(t time.Time) []string {
	if r.loc != nil {
		t = t.In(r.loc)
	}
	for _, s := range r.shifts {
		if inside(s.wins, t) {
			return s.chain
		}
	}
	return r.Default
}

// Page is one alert under escalation.
type Page struct {
	Alert     string    `json:"alert"`
	Org       string    `json:"org"`
	Title     string    `json:"title"`
	Severity  string    `json:"severity"`
	Chain     []string  `json:"chain"`
	Step      int       `json:"step"`  // index in Chain of the person last paged (-1: not yet)
	Paged     time.Time `json:"paged"` // when that person was paged
	Acked     bool      `json:"acked"`
	AckBy     string    `json:"ack_by,omitempty"`
	AckAt     time.Time `json:"ack_at,omitempty"`
	Exhausted bool      `json:"exhausted"` // every person paged, nobody answered
	Opened    time.Time `json:"opened"`
	Message   Message   `json:"message"`
}

// EscalatorConfig configures the on-call escalation.
type EscalatorConfig struct {
	Rota     Rota
	Channels map[string]Channel // the email and sms channels address each person
	Journal  monitor.JournalFunc
	Clock    func() time.Time
	Location *time.Location
	// StatePath keeps the pages across restarts (empty: memory only).
	StatePath  string
	ConsoleURL string
	// Pager sends to one person (default: the e-mail and SMS channels,
	// addressed to that person only). Tests replace it.
	Pager func(ctx context.Context, p Person, m Message) error
}

// Escalator pages the on-call chain. It is a detect.Emitter.
type Escalator struct {
	mu    sync.Mutex
	cfg   EscalatorConfig
	rota  *rota
	pages map[string]*Page
	kick  chan struct{}
	n     *Notifier // for the link only
	// custom: the Pager was given (tests); else the channels must reach
	// every person.
	custom bool
}

// maxPages bounds the pages kept; closed ones go first.
const maxPages = 1000

// NewEscalator checks the rota and the channels and restores the pages.
func NewEscalator(cfg EscalatorConfig) (*Escalator, error) {
	r, err := parseRota(cfg.Rota)
	if err != nil {
		return nil, err
	}
	if cfg.Journal == nil {
		return nil, fmt.Errorf("%w: oncall: a journal is required", ErrConfig)
	}
	if err := reachable(r, cfg); err != nil {
		return nil, err
	}
	if cfg.Clock == nil {
		cfg.Clock = time.Now
	}
	if cfg.Location == nil {
		cfg.Location = time.UTC
	}
	e := &Escalator{cfg: cfg, rota: r, pages: map[string]*Page{}, kick: make(chan struct{}, 1),
		n: &Notifier{cfg: Config{ConsoleURL: strings.TrimRight(cfg.ConsoleURL, "/")}}}
	e.custom = cfg.Pager != nil
	if !e.custom {
		e.cfg.Pager = e.page
	}
	if cfg.StatePath != "" {
		raw, err := os.ReadFile(cfg.StatePath) // #nosec G304 -- the instance's own state file
		if err == nil {
			var ps []*Page
			if json.Unmarshal(raw, &ps) == nil {
				for _, p := range ps {
					e.pages[p.Alert] = p
				}
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	}
	return e, nil
}

// reachable checks that every person can be paged.
func reachable(r *rota, cfg EscalatorConfig) error {
	if cfg.Pager != nil {
		return nil
	}
	_, hasMail := cfg.Channels[ChannelEmail].(*Email)
	_, hasSMS := cfg.Channels[ChannelSMS].(*SMS)
	if _, sim := cfg.Channels[ChannelSimulated].(*Simulated); sim {
		return nil // simulated mode: every page is recorded, nothing sent
	}
	for _, p := range r.people {
		if (p.Email == "" || !hasMail) && (p.Phone == "" || !hasSMS) {
			return fmt.Errorf("%w: oncall: %s cannot be reached: configure the e-mail relay or the SMS channel for their address (see .env.example)", ErrConfig, p.ID)
		}
	}
	return nil
}

// Emit opens a page for a serious alert (never blocks: the paging runs in
// Run).
func (e *Escalator) Emit(_ context.Context, a detect.Alert) error {
	if a.Severity < e.rota.min {
		return nil
	}
	e.mu.Lock()
	if _, ok := e.pages[a.ID]; ok {
		e.mu.Unlock()
		return nil
	}
	now := e.cfg.Clock()
	m := Message{Alert: a.ID, Rule: a.Rule, Title: a.Title, Severity: a.Severity.String(), Org: a.Org, Attack: a.Attack,
		Count: a.Count, FirstSeen: a.FirstSeen, LastSeen: a.LastSeen, Explain: Explain(a.Rule), Link: e.n.link(a.ID)}
	e.pages[a.ID] = &Page{Alert: a.ID, Org: a.Org, Title: a.Title, Severity: a.Severity.String(),
		Chain: append([]string(nil), e.rota.chainAt(now.In(e.cfg.Location))...), Step: -1, Opened: now.UTC(), Message: m}
	e.trim()
	e.mu.Unlock()
	select {
	case e.kick <- struct{}{}:
	default:
	}
	return nil
}

// trim drops the oldest closed pages beyond the bound.
func (e *Escalator) trim() {
	if len(e.pages) <= maxPages {
		return
	}
	var closed []*Page
	for _, p := range e.pages {
		if p.Acked || p.Exhausted {
			closed = append(closed, p)
		}
	}
	sort.Slice(closed, func(i, j int) bool { return closed[i].Opened.Before(closed[j].Opened) })
	for _, p := range closed {
		if len(e.pages) <= maxPages {
			break
		}
		delete(e.pages, p.Alert)
	}
}

// Run pages and escalates until ctx ends (every 30 s, at once after Emit).
func (e *Escalator) Run(ctx context.Context) {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		e.Tick(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-e.kick:
		}
	}
}

// Tick pages the first person of new pages, and the next person of pages
// left unacknowledged past the delay. The sending happens outside the
// lock: an acknowledgement is never held up by a slow relay.
func (e *Escalator) Tick(ctx context.Context) {
	type job struct {
		p      *Page
		person Person
		m      Message
		step   int
	}
	e.mu.Lock()
	now := e.cfg.Clock()
	var jobs []job
	var due []*Page
	for _, p := range e.pages {
		if !p.Acked && !p.Exhausted && (p.Step < 0 || now.Sub(p.Paged) >= e.rota.ack) {
			due = append(due, p)
		}
	}
	sort.Slice(due, func(i, j int) bool { return due[i].Opened.Before(due[j].Opened) })
	for _, p := range due {
		if p.Step+1 >= len(p.Chain) {
			p.Exhausted = true
			_ = e.cfg.Journal(ctx, "blue.oncall.exhausted", "", "ghost.blue.oncall", map[string]string{"alert": p.Alert, "org": p.Org, "steps": fmt.Sprint(len(p.Chain))})
			continue
		}
		p.Step++
		p.Paged = now.UTC()
		person, ok := e.rota.people[p.Chain[p.Step]]
		if !ok { // removed from the rota since: skip to the next
			person = Person{ID: p.Chain[p.Step]}
		}
		m := p.Message
		m.Explain.Action += fmt.Sprintf(" Pour prendre l'alerte en charge : ghostd blue ack -alert %s -as %s (ou depuis la console). Sans réponse sous %d minutes, la personne suivante de l'astreinte est prévenue.",
			p.Alert, person.ID, int(e.rota.ack/time.Minute))
		jobs = append(jobs, job{p, person, m, p.Step})
	}
	_ = e.save()
	e.mu.Unlock()
	for _, j := range jobs {
		err := e.cfg.Pager(ctx, j.person, j.m)
		data := map[string]string{"alert": j.p.Alert, "org": j.p.Org, "person": j.person.ID, "step": fmt.Sprint(j.step + 1), "result": "sent"}
		if err != nil {
			data["result"] = truncate(err.Error())
		}
		_ = e.cfg.Journal(ctx, "blue.oncall.paged", "", "ghost.blue.oncall", data)
	}
}

// page sends to one person, on every channel they can be reached on.
func (e *Escalator) page(ctx context.Context, p Person, m Message) error {
	var errs []error
	sent := false
	if sim, ok := e.cfg.Channels[ChannelSimulated].(*Simulated); ok {
		m.Title = "[astreinte " + p.ID + "] " + m.Title
		if err := sim.Send(ctx, m); err != nil {
			errs = append(errs, err)
		} else {
			sent = true
		}
	}
	if em, ok := e.cfg.Channels[ChannelEmail].(*Email); ok && p.Email != "" {
		one := *em
		one.to = []string{p.Email}
		if err := one.Send(ctx, m); err != nil {
			errs = append(errs, err)
		} else {
			sent = true
		}
	}
	if s, ok := e.cfg.Channels[ChannelSMS].(*SMS); ok && p.Phone != "" {
		one := *s
		one.to = []string{p.Phone}
		if err := one.Send(ctx, m); err != nil {
			errs = append(errs, err)
		} else {
			sent = true
		}
	}
	if sent {
		return nil
	}
	return errors.Join(errs...)
}

// ErrNotOnCall refuses an acknowledgement by someone outside the chain.
var ErrNotOnCall = errors.New("notify: only a person of the alert's on-call chain may acknowledge it")

// Ack stops the escalation of an alert. It is journaled before (with j, or
// the configured journal when j is nil: an operation that already holds
// the caller's lock passes its own); only a person of the alert's chain may
// acknowledge.
func (e *Escalator) Ack(ctx context.Context, alert, who string, j monitor.JournalFunc) (Page, error) {
	if j == nil {
		j = e.cfg.Journal
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	p, ok := e.pages[alert]
	if !ok {
		return Page{}, errors.New("notify: no on-call page for this alert")
	}
	member := false
	for _, id := range p.Chain {
		member = member || id == who
	}
	if !member {
		return Page{}, ErrNotOnCall
	}
	if p.Acked {
		return *p, nil
	}
	if err := j(ctx, "blue.oncall.ack", "", who, map[string]string{"alert": alert, "org": p.Org, "step": fmt.Sprint(p.Step + 1)}); err != nil {
		return Page{}, errors.Join(errors.New("acknowledgement not journaled"), err)
	}
	p.Acked, p.AckBy, p.AckAt = true, who, e.cfg.Clock().UTC()
	_ = e.save()
	return *p, nil
}

// SetRota replaces the rota (from the console); the open pages keep their
// chain.
func (e *Escalator) SetRota(r Rota) error {
	pr, err := parseRota(r)
	if err != nil {
		return err
	}
	cfg := e.cfg
	if !e.custom {
		cfg.Pager = nil
	}
	if err := reachable(pr, cfg); err != nil {
		return err
	}
	e.mu.Lock()
	e.rota = pr
	e.mu.Unlock()
	return nil
}

// OnCallView is what the console shows: who is on call now (names only),
// the rota, the open pages.
type OnCallView struct {
	Now   []string `json:"now"` // names, in escalation order
	Rota  Rota     `json:"rota"`
	Pages []Page   `json:"pages"`
}

// View returns the state. withContacts adds the addresses and numbers
// (administrators only).
func (e *Escalator) View(withContacts bool) OnCallView {
	e.mu.Lock()
	defer e.mu.Unlock()
	v := OnCallView{Rota: e.rota.Rota, Pages: []Page{}}
	for _, id := range e.rota.chainAt(e.cfg.Clock().In(e.cfg.Location)) {
		v.Now = append(v.Now, e.rota.people[id].Name)
	}
	if !withContacts {
		ps := make([]Person, len(v.Rota.People))
		for i, p := range v.Rota.People {
			ps[i] = Person{ID: p.ID, Name: p.Name}
		}
		v.Rota.People = ps
	}
	for _, p := range e.pages {
		c := *p
		c.Message = Message{}
		v.Pages = append(v.Pages, c)
	}
	sort.Slice(v.Pages, func(i, j int) bool { return v.Pages[i].Opened.After(v.Pages[j].Opened) })
	return v
}

func (e *Escalator) save() error {
	if e.cfg.StatePath == "" {
		return nil
	}
	ps := make([]*Page, 0, len(e.pages))
	for _, p := range e.pages {
		ps = append(ps, p)
	}
	b, _ := json.Marshal(ps)
	dir := filepath.Dir(e.cfg.StatePath)
	f, err := os.CreateTemp(dir, ".oncall-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() { _ = os.Remove(tmp) }()
	if _, err := f.Write(b); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, e.cfg.StatePath)
}
