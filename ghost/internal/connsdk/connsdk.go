// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package connsdk is the connector SDK (B9). A connector only says how to
// fetch one page from its API (Fetcher) and describes itself
// (Descriptor); the SDK brings the rest, the same for every connector:
//
//   - a persistent checkpoint, saved only once the records are handed
//     over (Commit), so a restart or a 24-hour outage loses nothing;
//   - a rate limit and a retry with exponential backoff and jitter, which
//     honours the API's quota answers (Retry-After);
//   - duplicate suppression by record identifier, kept across restarts;
//   - a schema contract checked on every record;
//   - a health state (A4): healthy, degraded or down, with the last error
//     and the lag since the last success.
package connsdk

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"time"
)

// Descriptor declares a connector: identity, least privileges, API
// version and schema contract. The permissions are the read-only scopes
// the operator grants; they are shown before the connector is enabled.
type Descriptor struct {
	Name        string   `json:"name"`
	APIVersion  string   `json:"api_version"`
	Permissions []string `json:"permissions"`
	Contract    Contract `json:"contract"`
}

// Contract is what each record must hold: top-level fields present and
// not empty. A record that breaks it is counted and set aside, never
// passed on silently.
type Contract struct {
	Required []string `json:"required"`
	// IDField names the record's identifier (duplicates); empty: the
	// record's SHA-256.
	IDField string `json:"id_field,omitempty"`
}

var nameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{1,63}$`)

// Validate checks a descriptor (a connector without declared permissions
// or API version is refused).
func (d Descriptor) Validate() error {
	switch {
	case !nameRE.MatchString(d.Name):
		return fmt.Errorf("connsdk: connector name %q", d.Name)
	case d.APIVersion == "":
		return fmt.Errorf("connsdk: %s: API version not declared", d.Name)
	case len(d.Permissions) == 0:
		return fmt.Errorf("connsdk: %s: permissions not declared", d.Name)
	}
	return nil
}

// Page is one answer of the API.
type Page struct {
	Records []json.RawMessage
	Next    string // cursor of the next page ("" with More false: up to date)
	More    bool   // another page is ready now
}

// Fetcher fetches the page at cursor ("" is the start).
type Fetcher interface {
	Fetch(ctx context.Context, cursor string) (Page, error)
}

// FetchFunc adapts a function.
type FetchFunc func(ctx context.Context, cursor string) (Page, error)

func (f FetchFunc) Fetch(ctx context.Context, cursor string) (Page, error) { return f(ctx, cursor) }

// QuotaError is returned by a fetcher when the API refuses for quota
// (HTTP 429 or 503 with Retry-After).
type QuotaError struct{ RetryAfter time.Duration }

func (e *QuotaError) Error() string {
	return fmt.Sprintf("quota reached, retry after %s", e.RetryAfter)
}

// PermanentError stops retries (bad credentials, missing permission):
// the connector is down until the operator acts.
type PermanentError struct{ Err error }

func (e *PermanentError) Error() string { return "permanent: " + e.Err.Error() }
func (e *PermanentError) Unwrap() error { return e.Err }

// Health states.
const (
	Healthy  = "sain"
	Degraded = "dégradé"
	Down     = "hors service"
)

// Health is the connector's state (A4).
type Health struct {
	Connector   string    `json:"connector"`
	APIVersion  string    `json:"api_version"`
	State       string    `json:"state"`
	LastSuccess time.Time `json:"last_success,omitzero"`
	LastError   string    `json:"last_error,omitempty"`
	Failures    int       `json:"consecutive_failures"`
	Quota       int       `json:"quota_answers"`
	Duplicates  int       `json:"duplicates"`
	Contract    int       `json:"contract_violations"`
	Delivered   int       `json:"delivered"`
}

// Config tunes a runner.
type Config struct {
	StateDir   string        // checkpoint file directory (required)
	Rate       float64       // pages per second (default 1)
	MaxBackoff time.Duration // default 15 min
	Down       int           // consecutive failures before "down" (default 5)
	Dedup      int           // identifiers remembered (default 10000)
	Idle       time.Duration // wait when the API is up to date (default 30 s)
	Now        func() time.Time
	Sleep      func(ctx context.Context, d time.Duration) error
}

// Runner drives one connector.
type Runner struct {
	d   Descriptor
	f   Fetcher
	cfg Config

	mu       sync.Mutex
	cp       checkpoint
	pending  *checkpoint // state to save at Commit
	pendingN int
	health   Health
	lastCall time.Time
}

type checkpoint struct {
	Cursor string   `json:"cursor"`
	Seen   []string `json:"seen"` // most recent identifiers, oldest first
	seen   map[string]bool
}

// New opens a runner and its checkpoint.
func New(d Descriptor, f Fetcher, cfg Config) (*Runner, error) {
	if err := d.Validate(); err != nil {
		return nil, err
	}
	if cfg.StateDir == "" || f == nil {
		return nil, errors.New("connsdk: a state directory and a fetcher are required")
	}
	if cfg.Rate <= 0 {
		cfg.Rate = 1
	}
	if cfg.MaxBackoff <= 0 {
		cfg.MaxBackoff = 15 * time.Minute
	}
	if cfg.Down <= 0 {
		cfg.Down = 5
	}
	if cfg.Dedup <= 0 {
		cfg.Dedup = 10000
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Idle <= 0 {
		cfg.Idle = 30 * time.Second
	}
	if cfg.Sleep == nil {
		cfg.Sleep = func(ctx context.Context, d time.Duration) error {
			t := time.NewTimer(d)
			defer t.Stop()
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-t.C:
				return nil
			}
		}
	}
	if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
		return nil, err
	}
	r := &Runner{d: d, f: f, cfg: cfg, health: Health{Connector: d.Name, APIVersion: d.APIVersion, State: Healthy}}
	b, err := os.ReadFile(r.path())
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return nil, err
	default:
		if err := json.Unmarshal(b, &r.cp); err != nil {
			return nil, fmt.Errorf("connsdk: %s: checkpoint unreadable (kept for the investigation): %w", d.Name, err)
		}
	}
	r.cp.index()
	return r, nil
}

func (c *checkpoint) index() {
	c.seen = make(map[string]bool, len(c.Seen))
	for _, id := range c.Seen {
		c.seen[id] = true
	}
}

func (r *Runner) path() string { return filepath.Join(r.cfg.StateDir, r.d.Name+".checkpoint.json") }

// Health returns the connector's state.
func (r *Runner) Health() Health {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.health
}

// Next returns the next records, new and valid, waiting while the API is
// up to date, rate-limited, over quota or failing (with backoff). The
// records must be handed over and then confirmed with Commit before the
// next call; without Commit, Next starts again from the same checkpoint.
func (r *Runner) Next(ctx context.Context) ([]json.RawMessage, error) {
	attempt := 0
	for {
		if err := r.pace(ctx); err != nil {
			return nil, err
		}
		r.mu.Lock()
		cursor := r.cp.Cursor
		r.mu.Unlock()
		page, err := r.f.Fetch(ctx, cursor)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if err != nil {
			wait, perm := r.failed(err, attempt)
			if perm {
				return nil, err
			}
			attempt++
			if err := r.cfg.Sleep(ctx, wait); err != nil {
				return nil, err
			}
			continue
		}
		attempt = 0
		out := r.accept(page)
		if len(out) > 0 {
			return out, nil
		}
		// Nothing new: commit the cursor (no records to hand over), then
		// wait before asking again unless another page is ready.
		if err := r.Commit(); err != nil {
			return nil, err
		}
		if !page.More {
			if err := r.cfg.Sleep(ctx, r.cfg.Idle); err != nil {
				return nil, err
			}
		}
	}
}

func (r *Runner) pace(ctx context.Context) error {
	r.mu.Lock()
	gap := time.Duration(float64(time.Second) / r.cfg.Rate)
	wait := r.lastCall.Add(gap).Sub(r.cfg.Now())
	r.mu.Unlock()
	if wait > 0 {
		if err := r.cfg.Sleep(ctx, wait); err != nil {
			return err
		}
	}
	r.mu.Lock()
	r.lastCall = r.cfg.Now()
	r.mu.Unlock()
	return nil
}

func (r *Runner) failed(err error, attempt int) (time.Duration, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.health.Failures++
	r.health.LastError = err.Error()
	var perm *PermanentError
	if errors.As(err, &perm) {
		r.health.State = Down
		return 0, true
	}
	if r.health.Failures >= r.cfg.Down {
		r.health.State = Down
	} else {
		r.health.State = Degraded
	}
	var q *QuotaError
	if errors.As(err, &q) {
		r.health.Quota++
		if q.RetryAfter > 0 {
			return min(q.RetryAfter, r.cfg.MaxBackoff), false
		}
	}
	return backoff(attempt, r.cfg.MaxBackoff), false
}

// backoff: 1 s doubled per attempt, capped, with ±20 % jitter.
func backoff(attempt int, max time.Duration) time.Duration {
	d := time.Second << min(attempt, 20)
	if d > max || d <= 0 {
		d = max
	}
	j := 0.8 + 0.4*rand.Float64() // #nosec G404 -- jitter, not a secret
	return time.Duration(float64(d) * j)
}

// accept filters a page: contract, duplicates. The new state waits for
// Commit.
func (r *Runner) accept(p Page) []json.RawMessage {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.health.Failures, r.health.LastError, r.health.State = 0, "", Healthy
	r.health.LastSuccess = r.cfg.Now().UTC()
	next := checkpoint{Cursor: p.Next, Seen: append([]string(nil), r.cp.Seen...)}
	if !p.More && p.Next == "" {
		next.Cursor = r.cp.Cursor // up to date: stay where we are
	}
	next.index()
	var out []json.RawMessage
	for _, rec := range p.Records {
		var m map[string]any
		parsed := json.Unmarshal(rec, &m) == nil
		// Without required fields, a record that is not an object is
		// passed on (the collector keeps it as unreadable).
		if (!parsed && len(r.d.Contract.Required) > 0) || (parsed && !r.d.Contract.holds(m)) {
			r.health.Contract++
			continue
		}
		id := recordID(r.d.Contract.IDField, m, rec)
		if next.seen[id] {
			r.health.Duplicates++
			continue
		}
		next.seen[id] = true
		next.Seen = append(next.Seen, id)
		out = append(out, rec)
	}
	if over := len(next.Seen) - r.cfg.Dedup; over > 0 {
		for _, id := range next.Seen[:over] {
			delete(next.seen, id)
		}
		next.Seen = next.Seen[over:]
	}
	r.pending, r.pendingN = &next, len(out)
	return out
}

func (c Contract) holds(m map[string]any) bool {
	for _, f := range c.Required {
		v, ok := m[f]
		if !ok || v == nil || v == "" {
			return false
		}
	}
	return true
}

func recordID(field string, m map[string]any, raw []byte) string {
	if field != "" {
		if v, ok := m[field].(string); ok && v != "" {
			return v
		}
	}
	s := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(s[:16])
}

// Commit saves the checkpoint once the records of the last Next are
// handed over (journaled and stored by the collector).
func (r *Runner) Commit() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.pending == nil {
		return nil
	}
	b, err := json.Marshal(r.pending)
	if err != nil {
		return err
	}
	tmp := r.path() + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, r.path()); err != nil {
		return err
	}
	r.health.Delivered += r.pendingN
	r.cp, r.pending = *r.pending, nil
	return nil
}
