// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package updater

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/threatintel"
	"github.com/SamGhosted/SENTINEL/ghost/internal/vulnprio"
)

// Fetcher gets the latest signed envelope of a base. The HTTPS mirror and
// the removable media directory are two Fetchers; tests use a stub. It
// returns ErrNotPublished when the source has no such base.
type Fetcher interface {
	Fetch(ctx context.Context, base string) ([]byte, error)
	Name() string
}

// ErrNotPublished: the source holds no version of the base.
var ErrNotPublished = errors.New("updater: the source publishes no such base")

// Alert is what the updater reports to the people on duty (E9).
type Alert struct {
	Severity string    `json:"severity"` // high (new KEV on the inventory), medium (update failed), low (stale)
	Kind     string    `json:"kind"`     // update-failed, base-stale, kev-new
	Base     string    `json:"base"`
	Title    string    `json:"title"`
	Hosts    []string  `json:"hosts,omitempty"`
	CVEs     []string  `json:"cves,omitempty"`
	At       time.Time `json:"at"`
}

// Alerter delivers alerts (journal, notification channels).
type Alerter interface {
	Alert(ctx context.Context, a Alert) error
}

// Exposure is one stored inventory hit by a CVE.
type Exposure struct {
	Host string
	CVE  string
}

// Reassessor reassesses the stored inventories offline after an install
// and returns, among the CVEs given, those present on them (the console
// implements it). It must not touch the network.
type Reassessor interface {
	Reassess(ctx context.Context, base string, watch map[string]bool) ([]Exposure, error)
}

// Journal records an action before it is applied (fail closed).
type Journal func(ctx context.Context, kind string, data map[string]string) error

// Config configures the updater.
type Config struct {
	// StateDir holds the kept versions and the state file (for instance
	// <workspace>/bases).
	StateDir string
	// InstallDir is where GHOST reads the bases (<workspace>/pkgdb).
	InstallDir string
	Trusted    threatintel.Trusted
	Bases      []string // the bases to keep up to date
	Journal    Journal  // required
	Alerter    Alerter  // optional
	Reassessor Reassessor
	Now        func() time.Time
	// Every overrides the period of a base (default: its kind's).
	Every map[string]time.Duration
}

// StaleAfter is the age after which a base is shown as stale (E21: 7 days).
const StaleAfter = 7 * 24 * time.Hour

// BaseState is the state of one base, as the console shows it.
type BaseState struct {
	Base      string    `json:"base"`
	Version   string    `json:"version,omitempty"`
	Previous  string    `json:"previous,omitempty"`
	Source    string    `json:"source,omitempty"`  // publisher's source
	Channel   string    `json:"channel,omitempty"` // mirror or removable media it came from
	Summary   string    `json:"summary,omitempty"`
	Installed time.Time `json:"installed,omitempty"`
	Checked   time.Time `json:"checked,omitempty"`
	Next      time.Time `json:"next,omitempty"`
	State     string    `json:"state"` // ok, failed, missing, stale
	LastError string    `json:"last_error,omitempty"`
	// StaleAlerted is when the "stale" alert last went out (once a day).
	StaleAlerted time.Time `json:"stale_alerted,omitempty"`
	// NewKEV lists the KEV entries the last install added (kev base): the
	// console reassesses its inventories and alerts on them at once.
	NewKEV []string `json:"new_kev,omitempty"`
}

// maxNewKEV bounds NewKEV.
const maxNewKEV = 2000

// State is the state file.
type State struct {
	Format    string      `json:"format"`
	Updated   time.Time   `json:"updated"`
	Bases     []BaseState `json:"bases"`
	Requested time.Time   `json:"requested,omitempty"` // an "update now" waiting
}

// StateFormat identifies the state file.
const StateFormat = "ghost.bases.state.v1"

// Updater keeps the bases.
type Updater struct {
	cfg   Config
	kinds map[string]Kind
	mu    sync.Mutex
}

// New checks the configuration.
func New(cfg Config) (*Updater, error) {
	if cfg.StateDir == "" || cfg.InstallDir == "" || cfg.Journal == nil || len(cfg.Trusted) == 0 {
		return nil, errors.New("updater: state and install directories, a journal and trusted keys are required")
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	u := &Updater{cfg: cfg, kinds: map[string]Kind{}}
	for _, b := range cfg.Bases {
		if !BaseRE.MatchString(b) {
			return nil, fmt.Errorf("updater: invalid base name %q", b)
		}
		k, err := KindOf(b, cfg.Trusted)
		if err != nil {
			return nil, err
		}
		if d, ok := cfg.Every[b]; ok {
			if d < time.Hour || d > 30*24*time.Hour {
				return nil, fmt.Errorf("updater: period of %s must be between 1 h and 30 days", b)
			}
			k.Every = d
		}
		u.kinds[b] = k
	}
	if len(u.kinds) == 0 {
		return nil, errors.New("updater: no base to keep")
	}
	for _, d := range []string{cfg.StateDir, cfg.InstallDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return nil, err
		}
	}
	return u, nil
}

func (u *Updater) statePath() string { return filepath.Join(u.cfg.StateDir, "state.json") }

// ReadState reads the state file of a state directory (the console uses
// it without an Updater). A missing file is an empty state.
func ReadState(stateDir string) (State, error) {
	raw, err := os.ReadFile(filepath.Join(stateDir, "state.json")) // #nosec G304 -- the configured state directory
	if errors.Is(err, os.ErrNotExist) {
		return State{Format: StateFormat}, nil
	}
	if err != nil {
		return State{}, err
	}
	var s State
	if err := json.Unmarshal(raw, &s); err != nil || s.Format != StateFormat {
		return State{}, errors.New("updater: damaged state file")
	}
	return s, nil
}

func (u *Updater) loadState() State {
	s, err := ReadState(u.cfg.StateDir)
	if err != nil {
		s = State{Format: StateFormat}
	}
	have := map[string]bool{}
	for _, b := range s.Bases {
		have[b.Base] = true
	}
	for b := range u.kinds {
		if !have[b] {
			s.Bases = append(s.Bases, BaseState{Base: b, State: "missing"})
		}
	}
	sort.Slice(s.Bases, func(i, j int) bool { return s.Bases[i].Base < s.Bases[j].Base })
	return s
}

func (u *Updater) saveState(s State) error {
	s.Format, s.Updated = StateFormat, u.cfg.Now().UTC()
	b, _ := json.MarshalIndent(s, "", " ")
	return writeAtomic(u.statePath(), b, 0o644)
}

func (s *State) entry(base string) *BaseState {
	for i := range s.Bases {
		if s.Bases[i].Base == base {
			return &s.Bases[i]
		}
	}
	s.Bases = append(s.Bases, BaseState{Base: base})
	return &s.Bases[len(s.Bases)-1]
}

// Request records an "update now" (the console's button): the service
// picks it up at its next check. Journaling is the caller's.
func Request(stateDir string, now time.Time) error {
	s, err := ReadState(stateDir)
	if err != nil {
		return err
	}
	s.Format, s.Requested = StateFormat, now.UTC()
	b, _ := json.MarshalIndent(s, "", " ")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return err
	}
	return writeAtomic(filepath.Join(stateDir, "state.json"), b, 0o644)
}

// Result is what one update round did for one base.
type Result struct {
	Base    string `json:"base"`
	Outcome string `json:"outcome"` // installed, current, failed, skipped
	Version string `json:"version,omitempty"`
	Error   string `json:"error,omitempty"`
}

// Due reports whether a round should run now: a request is waiting, or a
// base is due.
func (u *Updater) Due() bool {
	s := u.loadState()
	now := u.cfg.Now()
	if !s.Requested.IsZero() {
		return true
	}
	for _, b := range s.Bases {
		if _, ok := u.kinds[b.Base]; ok && (b.Next.IsZero() || !now.Before(b.Next)) {
			return true
		}
	}
	return false
}

// Run fetches every base that is due (all of them with force or after a
// request) from f and installs what is new. One base failing never stops
// the others.
func (u *Updater) Run(ctx context.Context, f Fetcher, force bool) ([]Result, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	s := u.loadState()
	now := u.cfg.Now().UTC()
	if !s.Requested.IsZero() {
		force = true
		s.Requested = time.Time{}
	}
	var out []Result
	for _, base := range u.names() {
		st := s.entry(base)
		if !force && !st.Next.IsZero() && now.Before(st.Next) {
			out = append(out, Result{Base: base, Outcome: "skipped", Version: st.Version})
			continue
		}
		raw, err := f.Fetch(ctx, base)
		if err == nil {
			var r Result
			r, err = u.install(ctx, &s, base, raw, f.Name())
			if err == nil {
				out = append(out, r)
			}
		}
		st = s.entry(base)
		st.Checked, st.Next = now, now.Add(u.kinds[base].Every)
		if err != nil {
			out = append(out, Result{Base: base, Outcome: "failed", Version: st.Version, Error: err.Error()})
			u.failed(ctx, st, err)
		}
	}
	u.markStale(ctx, &s)
	return out, u.saveState(s)
}

// Import installs the bases found in a directory (removable media), with
// the same checks; bases the directory does not hold are left as they are.
func (u *Updater) Import(ctx context.Context, dir string) ([]Result, error) {
	f := DirFetcher{Dir: dir}
	u.mu.Lock()
	defer u.mu.Unlock()
	s := u.loadState()
	var out []Result
	for _, base := range u.names() {
		raw, err := f.Fetch(ctx, base)
		if errors.Is(err, ErrNotPublished) {
			continue
		}
		if err == nil {
			var r Result
			if r, err = u.install(ctx, &s, base, raw, "support:"+filepath.Base(dir)); err == nil {
				out = append(out, r)
				continue
			}
		}
		out = append(out, Result{Base: base, Outcome: "failed", Error: err.Error()})
		u.failed(ctx, s.entry(base), err)
	}
	u.markStale(ctx, &s)
	return out, u.saveState(s)
}

func (u *Updater) names() []string {
	var out []string
	for b := range u.kinds {
		out = append(out, b)
	}
	sort.Strings(out)
	return out
}

// failed records a failure: the base in service stays, the alert goes out.
func (u *Updater) failed(ctx context.Context, st *BaseState, err error) {
	st.LastError = truncate(err.Error(), 300)
	if st.Version == "" {
		st.State = "missing"
	} else {
		st.State = "failed"
	}
	if u.cfg.Alerter != nil {
		_ = u.cfg.Alerter.Alert(ctx, Alert{Severity: "medium", Kind: "update-failed", Base: st.Base, At: u.cfg.Now().UTC(),
			Title: "Mise à jour de la base " + st.Base + " refusée ou impossible : la version " + orNone(st.Version) + " reste en service"})
	}
}

// markStale flags (and alerts on, once a day at most) bases older than
// StaleAfter.
func (u *Updater) markStale(ctx context.Context, s *State) {
	now := u.cfg.Now().UTC()
	for i := range s.Bases {
		b := &s.Bases[i]
		if b.Version == "" || b.Installed.IsZero() || now.Sub(b.Installed) <= StaleAfter {
			continue
		}
		if b.State == "ok" {
			b.State = "stale"
		}
		if !b.StaleAlerted.IsZero() && now.Sub(b.StaleAlerted) < 24*time.Hour {
			continue
		}
		b.StaleAlerted = now
		if u.cfg.Alerter != nil {
			_ = u.cfg.Alerter.Alert(ctx, Alert{Severity: "low", Kind: "base-stale", Base: b.Base, At: now,
				Title: fmt.Sprintf("La base %s date de %d jours : les résultats peuvent manquer des faiblesses récentes", b.Base, int(now.Sub(b.Installed).Hours()/24))})
		}
	}
}

// install checks an envelope completely, then writes it. Any error leaves
// the installed base untouched.
func (u *Updater) install(ctx context.Context, s *State, base string, raw []byte, channel string) (Result, error) {
	k := u.kinds[base]
	env, err := Open(raw, u.cfg.Trusted)
	if err != nil {
		return Result{}, err
	}
	if env.Base != base {
		return Result{}, fmt.Errorf("updater: the envelope is for base %q, not %q", env.Base, base)
	}
	if env.Size > k.MaxBytes {
		return Result{}, errors.New("updater: the base is larger than its bound")
	}
	st := s.entry(base)
	if st.Version != "" && env.Version <= st.Version {
		if env.Version == st.Version {
			st.State, st.LastError = "ok", ""
			return Result{Base: base, Outcome: "current", Version: st.Version}, nil
		}
		return Result{}, fmt.Errorf("updater: version %s is older than the installed %s (refused: no return to an old base)", env.Version, st.Version)
	}
	// Same content as the installed base (an official source republished
	// unchanged): nothing to install, the base is just confirmed current.
	if st.Version != "" {
		if cur, rerr := os.ReadFile(filepath.Join(u.cfg.InstallDir, k.File)); rerr == nil { // #nosec G304 -- fixed file name of a known base
			if sum := sha256.Sum256(cur); hex.EncodeToString(sum[:]) == env.SHA256 {
				st.State, st.LastError = "ok", ""
				return Result{Base: base, Outcome: "current", Version: st.Version}, nil
			}
		}
	}
	summary, err := k.Validate(env.Payload)
	if err != nil {
		return Result{}, fmt.Errorf("updater: content refused: %w", err)
	}
	var oldKEV map[string]bool
	if base == "kev" {
		oldKEV = u.installedKEV()
	}
	data := map[string]string{"base": base, "version": env.Version, "previous": st.Version, "sha256": env.SHA256,
		"key_id": env.Signature.KeyID, "channel": channel}
	if err := u.cfg.Journal(ctx, "bases.install", data); err != nil {
		return Result{}, errors.Join(errors.New("updater: install not journaled, nothing changed"), err)
	}
	// Keep the version (for a later rollback), then replace the installed
	// file in one rename.
	keep := filepath.Join(u.cfg.StateDir, base, env.Version+".json")
	if err := writeAtomic(keep, raw, 0o600); err != nil {
		return Result{}, err
	}
	if err := writeAtomic(filepath.Join(u.cfg.InstallDir, k.File), env.Payload, 0o600); err != nil {
		return Result{}, err
	}
	st.Previous, st.Version = st.Version, env.Version
	st.Source, st.Channel, st.Summary = env.Source, channel, summary
	st.Installed, st.State, st.LastError = u.cfg.Now().UTC(), "ok", ""
	st.NewKEV = nil
	if base == "kev" && oldKEV != nil {
		st.NewKEV = newEntries(env.Payload, oldKEV)
	}
	u.prune(base, st.Version, st.Previous)
	u.afterInstall(ctx, base, st.NewKEV)
	return Result{Base: base, Outcome: "installed", Version: env.Version}, nil
}

// prune keeps the installed and the previous version only.
func (u *Updater) prune(base string, keep ...string) {
	files, _ := filepath.Glob(filepath.Join(u.cfg.StateDir, base, "*.json"))
	k := map[string]bool{}
	for _, v := range keep {
		k[v+".json"] = true
	}
	for _, f := range files {
		if !k[filepath.Base(f)] {
			_ = os.Remove(f)
		}
	}
}

func (u *Updater) installedKEV() map[string]bool {
	raw, err := os.ReadFile(filepath.Join(u.cfg.InstallDir, u.kinds["kev"].File)) // #nosec G304 -- the configured install directory
	if err != nil {
		return nil
	}
	k, err := vulnprio.ParseKEV(raw)
	if err != nil {
		return nil
	}
	out := map[string]bool{}
	for id := range k.Entries {
		out[id] = true
	}
	return out
}

// newEntries lists the KEV entries of payload that old did not have.
func newEntries(payload []byte, old map[string]bool) []string {
	k, err := vulnprio.ParseKEV(payload)
	if err != nil {
		return nil
	}
	var out []string
	for id := range k.Entries {
		if !old[id] {
			out = append(out, id)
		}
	}
	sort.Strings(out)
	if len(out) > maxNewKEV {
		out = out[:maxNewKEV]
	}
	return out
}

// afterInstall has the stored inventories reassessed offline when a
// Reassessor is configured (in production the console does it from the
// state file, see NewKEV); a new KEV entry present on one raises an
// immediate alert.
func (u *Updater) afterInstall(ctx context.Context, base string, newKEV []string) {
	if u.cfg.Reassessor == nil {
		return
	}
	watch := map[string]bool{}
	for _, id := range newKEV {
		watch[id] = true
	}
	hits, err := u.cfg.Reassessor.Reassess(ctx, base, watch)
	if err != nil {
		if u.cfg.Alerter != nil {
			_ = u.cfg.Alerter.Alert(ctx, Alert{Severity: "medium", Kind: "reassess-failed", Base: base, At: u.cfg.Now().UTC(),
				Title: "Réévaluation hors ligne après la mise à jour de " + base + " impossible : " + truncate(err.Error(), 200)})
		}
		return
	}
	if a, ok := KEVAlert(base, hits, u.cfg.Now()); ok && u.cfg.Alerter != nil {
		_ = u.cfg.Alerter.Alert(ctx, a)
	}
}

// KEVAlert builds the immediate alert of new KEV entries found on the
// inventory (none when hits is empty).
func KEVAlert(base string, hits []Exposure, now time.Time) (Alert, bool) {
	if len(hits) == 0 {
		return Alert{}, false
	}
	hosts, cves := map[string]bool{}, map[string]bool{}
	for _, h := range hits {
		hosts[h.Host], cves[h.CVE] = true, true
	}
	a := Alert{Severity: "high", Kind: "kev-new", Base: base, At: now.UTC(), Hosts: sortedKeys(hosts), CVEs: sortedKeys(cves)}
	a.Title = fmt.Sprintf("Nouvelle faiblesse exploitée activement (CISA KEV) présente sur %d équipement(s) de l'inventaire : %s",
		len(a.Hosts), strings.Join(a.CVEs, ", "))
	return a, true
}

// Rollback puts the previous version of a base back in service. It is
// journaled before.
func (u *Updater) Rollback(ctx context.Context, base string) (Result, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	k, ok := u.kinds[base]
	if !ok {
		return Result{}, fmt.Errorf("updater: unknown base %q", base)
	}
	s := u.loadState()
	st := s.entry(base)
	if st.Previous == "" {
		return Result{}, errors.New("updater: no previous version kept for " + base)
	}
	raw, err := os.ReadFile(filepath.Join(u.cfg.StateDir, base, st.Previous+".json")) // #nosec G304 -- a validated version name
	if err != nil {
		return Result{}, err
	}
	env, err := Open(raw, u.cfg.Trusted)
	if err != nil {
		return Result{}, err
	}
	if _, err := k.Validate(env.Payload); err != nil {
		return Result{}, fmt.Errorf("updater: the kept version no longer verifies: %w", err)
	}
	if err := u.cfg.Journal(ctx, "bases.rollback", map[string]string{"base": base, "from": st.Version, "to": st.Previous}); err != nil {
		return Result{}, errors.Join(errors.New("updater: rollback not journaled, nothing changed"), err)
	}
	if err := writeAtomic(filepath.Join(u.cfg.InstallDir, k.File), env.Payload, 0o600); err != nil {
		return Result{}, err
	}
	// The rolled-back version is the ceiling until a newer one arrives:
	// the bad version stays above it and would be refused as current, so
	// it is forgotten as well.
	bad := st.Version
	st.Version, st.Previous, st.Installed, st.State, st.LastError = st.Previous, "", u.cfg.Now().UTC(), "ok", "rolled back from "+bad
	_ = os.Remove(filepath.Join(u.cfg.StateDir, base, bad+".json"))
	return Result{Base: base, Outcome: "rolled-back", Version: st.Version}, u.saveState(s)
}

// State returns the current state.
func (u *Updater) State() State {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.loadState()
}

func writeAtomic(path string, b []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() { _ = os.Remove(tmp) }()
	if _, err := f.Write(b); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp, mode); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

func orNone(v string) string {
	if v == "" {
		return "(aucune)"
	}
	return v
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
