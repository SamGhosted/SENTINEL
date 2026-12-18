// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package av

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
)

// Config of the agent (agent.json).
type Config struct {
	ID             string   `json:"id"`
	StateDir       string   `json:"state_dir"`
	Trusted        string   `json:"trusted_keys"` // PEM of the console's keys (packs, orders)
	Watch          []string `json:"watch"`        // sensitive folders, scanned on change
	FIM            []string `json:"fim"`          // files and folders under integrity
	ScanRoots      []string `json:"scan_roots"`   // full scan
	Exclude        []string `json:"exclude"`
	ScanEveryHours int      `json:"scan_every_hours"`
	SyslogNetwork  string   `json:"syslog_network"` // tcp or udp
	SyslogAddr     string   `json:"syslog_addr"`    // GHOST Blue syslog input
	OrdersDir      string   `json:"orders_dir"`     // approved orders dropped by the console relay
	// Agent connector of GHOST Blue (A1, preferred to syslog): HTTPS with
	// mutual TLS, acknowledged by the collector.
	BlueURL     string `json:"blue_url"`      // https://ghost.example:6515/v1/agent/events
	BlueCA      string `json:"blue_ca"`       // CA of GHOST's certificate (pinned)
	AgentCert   string `json:"agent_cert"`    // the agent's client certificate
	AgentKey    string `json:"agent_key"`     // and its key (file readable by the agent only)
	QueueMax    int    `json:"queue_max"`     // outbox bound in records (default 10000)
	QueueMaxMiB int    `json:"queue_max_mib"` // outbox bound in MiB (default 32)
	// Enriched Linux collection (B5): on by default on Linux.
	LinuxCollectOff bool `json:"linux_collect_off,omitempty"`
	// Console's agents server, pinned by its certificate's SHA-256, for
	// the automatic renewal of the agent's certificate (B6).
	ConsoleURL string `json:"console_url,omitempty"`
	ConsolePin string `json:"console_pin,omitempty"`
	// PseudonymizeUsers replaces user names with a keyed hash in Linux
	// records (the key stays in StateDir).
	PseudonymizeUsers bool `json:"pseudonymize_users,omitempty"`
}

// DefaultConfig fills the defaults for the platform.
func (c *Config) Defaults() {
	if c.StateDir == "" {
		c.StateDir = "/var/lib/ghost-agent"
		if runtime.GOOS == "windows" {
			c.StateDir = `C:\ProgramData\GHOST\agent`
		}
	}
	if len(c.Watch) == 0 {
		c.Watch = []string{"/tmp", "/var/tmp", "/dev/shm"}
		if runtime.GOOS == "windows" {
			c.Watch = []string{`C:\Users\Public`, `C:\Windows\Temp`}
		}
	}
	if len(c.FIM) == 0 {
		c.FIM = []string{"/etc/passwd", "/etc/shadow", "/etc/sudoers", "/etc/crontab", "/etc/cron.d", "/etc/systemd/system", "/root/.ssh"}
		if runtime.GOOS == "windows" {
			c.FIM = []string{`C:\Windows\System32\drivers\etc\hosts`, `C:\Windows\System32\Tasks`}
		}
	}
	if len(c.ScanRoots) == 0 {
		c.ScanRoots = []string{"/home", "/root", "/srv", "/var/www", "/opt", "/usr/local/bin", "/tmp"}
		if runtime.GOOS == "windows" {
			c.ScanRoots = []string{`C:\Users`, `C:\ProgramData`}
		}
	}
	if c.ScanEveryHours == 0 {
		c.ScanEveryHours = 24
	}
	if c.OrdersDir == "" {
		c.OrdersDir = filepath.Join(c.StateDir, "orders")
	}
}

// Agent is the running agent.
type Agent struct {
	Cfg     Config
	Keys    []ed25519.PublicKey
	Journal Journal
	// Outbox holds the events until GHOST Blue acknowledges them, and
	// Transport delivers them (A1). Without an outbox the events stay in
	// the agent's ledger only; without a transport they wait in the outbox.
	Outbox    *Outbox
	Transport Transport
	Host      string // reported host name (default: os.Hostname)
	Log       func(string)
	Now       func() time.Time

	mu      sync.Mutex
	scanner *Scanner
	pack    int64
	seen    map[string]time.Time // watched file -> mtime scanned

	health    Health
	kick      chan struct{} // wakes the delivery loop
	lastCPU   float64
	lastCPUAt time.Time

	approvers *Approvers // signed list of approval keys (A2); nil: orders refused
	replay    *Replay    // orders already executed
}

// Health is the agent's own state, published by its heartbeat.
type Health struct {
	// Degraded is set while a detection or change could not be journaled
	// or queued: the agent says it, rather than looking healthy.
	Degraded      bool      `json:"degraded"`
	LastError     string    `json:"last_error,omitempty"`
	LastErrorAt   time.Time `json:"last_error_at,omitzero"`
	JournalErrors uint64    `json:"journal_errors"`
	SendErrors    uint64    `json:"send_errors"`
	LastSent      time.Time `json:"last_sent,omitzero"`
	LastCollect   time.Time `json:"last_collect,omitzero"`
}

// Status is what "ghost-agent status" and the heartbeat report.
type Status struct {
	Agent        string   `json:"agent"`
	Health       Health   `json:"health"`
	Queue        Counters `json:"queue"`
	Acknowledged bool     `json:"acknowledged"` // the transport has collector acknowledgements
}

func (a *Agent) degrade(what string, err error) {
	a.mu.Lock()
	a.health.Degraded = true
	a.health.LastError = what + ": " + err.Error()
	a.health.LastErrorAt = a.now().UTC()
	if what == "journal" {
		a.health.JournalErrors++
	}
	a.mu.Unlock()
	a.logf("ÉTAT DÉGRADÉ : %s : %v", what, err)
	a.saveStatus()
}

// Status returns the agent's state.
func (a *Agent) Status() Status {
	a.mu.Lock()
	st := Status{Agent: a.Cfg.ID, Health: a.health}
	a.mu.Unlock()
	if a.Outbox != nil {
		st.Queue = a.Outbox.Counters()
	}
	if a.Transport != nil {
		st.Acknowledged = a.Transport.Acknowledged()
	}
	return st
}

// saveStatus writes status.json for "ghost-agent status" (best effort).
func (a *Agent) saveStatus() {
	if a.Cfg.StateDir == "" {
		return
	}
	b, _ := json.MarshalIndent(a.Status(), "", "  ")
	tmp := filepath.Join(a.Cfg.StateDir, ".status.tmp")
	if os.WriteFile(tmp, b, 0o600) == nil {
		_ = os.Rename(tmp, filepath.Join(a.Cfg.StateDir, "status.json"))
	}
}

func (a *Agent) host() string {
	if a.Host != "" {
		return a.Host
	}
	h, _ := os.Hostname()
	return h
}

// event is one event to report: journaled first, then queued.
type event struct {
	kind     string            // ledger kind
	data     map[string]string // ledger data
	severity int
	line     string // syslog message, without the identifier
	action   string // v1 action
	attrs    map[string]string
}

// emit journals then queues events, in order. If the ledger refuses one,
// it and the following ones are not sent (an event never leaves the agent
// without its trace), counted as lost and the agent turns degraded.
func (a *Agent) emit(ctx context.Context, evs []event) error {
	now := a.now().UTC()
	for i, e := range evs {
		id := NewEventID()
		data := map[string]string{"event_id": id}
		for k, v := range e.data {
			data[k] = v
		}
		if _, err := a.Journal.Append(ctx, audit.Event{Time: now, Actor: "ghost-agent:" + a.Cfg.ID, Kind: e.kind, Data: data}); err != nil {
			if a.Outbox != nil {
				a.Outbox.Lost(LostJournal, len(evs)-i)
			}
			a.degrade("journal", err)
			return fmt.Errorf("journal unavailable, %d event(s) not reported: %w", len(evs)-i, err)
		}
		if a.Outbox == nil {
			continue
		}
		attrs := map[string]string{}
		for k, v := range e.attrs {
			if v != "" {
				attrs[k] = v
			}
		}
		v1, _ := json.Marshal(map[string]any{"id": id, "time": now.Format(time.RFC3339Nano), "kind": "file", "action": e.action,
			"host": a.host(), "process": "ghost-agent", "attrs": attrs})
		if err := a.Outbox.Add(Record{ID: id, Severity: e.severity, Line: e.action + " id=" + id + " " + e.line, Event: v1, Queued: now}); err != nil {
			a.degrade("file d'envoi", err)
			return fmt.Errorf("event %s journaled but not queued: %w", id, err)
		}
	}
	if len(evs) > 0 {
		// Journaled and queued again: the agent is no longer degraded. The
		// loss counters and the last error keep the history.
		a.mu.Lock()
		was := a.health.Degraded
		a.health.Degraded = false
		a.mu.Unlock()
		if was {
			a.logf("état normal rétabli : les évènements sont de nouveau journalisés et mis en file")
			a.saveStatus()
		}
	}
	a.wake()
	return nil
}

func (a *Agent) wake() {
	a.mu.Lock()
	k := a.kick
	a.mu.Unlock()
	if k != nil {
		select {
		case k <- struct{}{}:
		default:
		}
	}
}

// Journal is the agent's local signed ledger.
type Journal interface {
	Append(ctx context.Context, e audit.Event) (audit.Entry, error)
}

func (a *Agent) logf(f string, v ...any) {
	if a.Log != nil {
		a.Log(fmt.Sprintf(f, v...))
	}
}

func (a *Agent) now() time.Time {
	if a.Now != nil {
		return a.Now()
	}
	return time.Now()
}

// Load reads the installed signature pack (or only the built-in rules).
func (a *Agent) Load() error {
	var rules []string
	var hashes map[string]string
	raw, err := os.ReadFile(filepath.Join(a.Cfg.StateDir, "signatures.json"))
	if err == nil {
		p, err := OpenPack(raw, a.Keys, -1)
		if err != nil {
			return fmt.Errorf("installed signatures refused: %w", err)
		}
		rules, hashes, a.pack = p.Rules, p.Hashes, p.Version
	}
	s, err := NewScanner(rules, hashes)
	if err != nil {
		return err
	}
	var list *Approvers
	if raw, err := os.ReadFile(filepath.Join(a.Cfg.StateDir, "approvers.json")); err == nil {
		l, err := OpenApprovers(raw, a.Keys, -1)
		if err != nil {
			return fmt.Errorf("installed approver list refused: %w", err)
		}
		list = &l
	}
	rp, err := OpenReplay(a.Cfg.StateDir)
	if err != nil {
		return err
	}
	a.mu.Lock()
	a.scanner, a.approvers, a.replay = s, list, rp
	a.mu.Unlock()
	return nil
}

// InstallApprovers verifies and installs a signed approver list (journaled
// first). Its version must be newer than the installed one.
func (a *Agent) InstallApprovers(ctx context.Context, raw []byte) (Approvers, error) {
	a.mu.Lock()
	cur := int64(-1)
	if a.approvers != nil {
		cur = a.approvers.Version
	}
	a.mu.Unlock()
	l, err := OpenApprovers(raw, a.Keys, cur)
	if err != nil {
		return Approvers{}, err
	}
	var ids []string
	for _, k := range l.Keys {
		st := k.KeyID + ":" + k.Subject + ":" + k.Role
		if k.Revoked {
			st += ":revoked"
		}
		ids = append(ids, st)
	}
	if _, err := a.Journal.Append(ctx, audit.Event{Time: a.now().UTC(), Actor: "ghost-agent:" + a.Cfg.ID, Kind: "av.approvers.install",
		Data: map[string]string{"version": fmt.Sprint(l.Version), "keys": strings.Join(ids, ","), "min_approvals": fmt.Sprint(l.MinApprovals),
			"min_client": fmt.Sprint(l.MinClient), "key_id": l.KeyID}}); err != nil {
		return Approvers{}, fmt.Errorf("not journaled, not installed: %w", err)
	}
	if err := os.WriteFile(filepath.Join(a.Cfg.StateDir, "approvers.json"), raw, 0o600); err != nil {
		return Approvers{}, err
	}
	a.mu.Lock()
	a.approvers = &l
	a.mu.Unlock()
	return l, nil
}

// InstallPack verifies and installs a signature update (journaled first).
func (a *Agent) InstallPack(ctx context.Context, raw []byte) (Pack, error) {
	p, err := OpenPack(raw, a.Keys, a.pack)
	if err != nil {
		return Pack{}, err
	}
	if _, err := a.Journal.Append(ctx, audit.Event{Time: a.now().UTC(), Actor: "ghost-agent:" + a.Cfg.ID, Kind: "av.pack.install",
		Data: map[string]string{"version": fmt.Sprint(p.Version), "rules": fmt.Sprint(len(p.Rules)), "hashes": fmt.Sprint(len(p.Hashes)), "key_id": p.KeyID}}); err != nil {
		return Pack{}, fmt.Errorf("not journaled, not installed: %w", err)
	}
	if err := os.WriteFile(filepath.Join(a.Cfg.StateDir, "signatures.json"), raw, 0o600); err != nil {
		return Pack{}, err
	}
	return p, a.Load()
}

func (a *Agent) report(ctx context.Context, ds []Detection) error {
	a.mu.Lock()
	a.health.LastCollect = a.now().UTC()
	a.mu.Unlock()
	if len(ds) == 0 {
		return nil
	}
	evs := make([]event, 0, len(ds))
	for _, d := range ds {
		a.logf("DÉTECTION %s : %s (%s)", d.Path, d.Name, d.Kind)
		evs = append(evs, event{kind: "av.detection", severity: 2,
			data:   map[string]string{"path": d.Path, "sha256": d.SHA256, "name": d.Name, "kind": d.Kind},
			action: "malware.detected", line: strings.TrimPrefix(DetectionLine(d), "malware.detected "),
			attrs: map[string]string{"rule": d.Name, "kind": d.Kind, "path": d.Path, "sha256": d.SHA256, "size": fmt.Sprint(d.Size)}})
	}
	return a.emit(ctx, evs)
}

// ScanNow scans paths on demand.
func (a *Agent) ScanNow(ctx context.Context, paths []string) (Report, error) {
	a.mu.Lock()
	s := a.scanner
	a.mu.Unlock()
	all := Report{Root: strings.Join(paths, ","), Started: a.now().UTC().Format(time.RFC3339), Detections: []Detection{}}
	for _, p := range paths {
		r := s.ScanTree(p, a.Cfg.Exclude)
		all.Files += r.Files
		all.Skipped += r.Skipped
		all.Errors += r.Errors
		all.Detections = append(all.Detections, r.Detections...)
	}
	all.Ended = a.now().UTC().Format(time.RFC3339)
	return all, a.report(ctx, all.Detections)
}

// WatchOnce scans the files of the watched folders that are new or
// changed since the last pass.
func (a *Agent) WatchOnce(ctx context.Context) ([]Detection, error) {
	a.mu.Lock()
	s := a.scanner
	if a.seen == nil {
		a.seen = map[string]time.Time{}
	}
	a.mu.Unlock()
	var out []Detection
	for _, root := range a.Cfg.Watch {
		_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !d.Type().IsRegular() {
				return nil
			}
			info, err := d.Info()
			if err != nil {
				return nil
			}
			a.mu.Lock()
			last, ok := a.seen[p]
			a.seen[p] = info.ModTime()
			a.mu.Unlock()
			if ok && !info.ModTime().After(last) {
				return nil
			}
			ds, _ := s.ScanFile(p)
			out = append(out, ds...)
			return nil
		})
	}
	err := a.report(ctx, out)
	if err != nil {
		// Not reported (ledger or outbox refused): the files are examined
		// again at the next pass instead of being taken as seen.
		a.mu.Lock()
		for _, d := range out {
			delete(a.seen, d.Path)
		}
		a.mu.Unlock()
	}
	return out, err
}

// Baseline records the integrity baseline (journaled).
func (a *Agent) Baseline(ctx context.Context) (Baseline, error) {
	b := Snapshot(a.Cfg.FIM, 256<<20)
	if _, err := a.Journal.Append(ctx, audit.Event{Time: a.now().UTC(), Actor: "ghost-agent:" + a.Cfg.ID, Kind: "av.fim.baseline",
		Data: map[string]string{"files": fmt.Sprint(len(b))}}); err != nil {
		return nil, err
	}
	raw, _ := json.Marshal(b)
	return b, os.WriteFile(filepath.Join(a.Cfg.StateDir, "fim-baseline.json"), raw, 0o600)
}

// CheckIntegrity compares the watched files to the baseline.
func (a *Agent) CheckIntegrity(ctx context.Context) ([]Change, error) {
	raw, err := os.ReadFile(filepath.Join(a.Cfg.StateDir, "fim-baseline.json"))
	if err != nil {
		return nil, errors.New("no integrity baseline: run ghost-agent baseline")
	}
	var old Baseline
	if err := json.Unmarshal(raw, &old); err != nil {
		return nil, err
	}
	ch := Diff(old, Snapshot(a.Cfg.FIM, 256<<20))
	if len(ch) == 0 {
		return nil, nil
	}
	evs := make([]event, 0, len(ch))
	for _, c := range ch {
		evs = append(evs, event{kind: "av.fim.change", severity: 4, data: map[string]string{"path": c.Path, "what": c.What},
			action: "fim.changed", line: strings.TrimPrefix(ChangeLine(c), "fim.changed "),
			attrs: map[string]string{"what": c.What, "path": c.Path}})
	}
	return ch, a.emit(ctx, evs)
}

// Execute runs an approved order: the console's signature and each
// approver's signature verified by the agent itself, the order recorded as
// executed (it never runs twice), journaled, then done. A refusal is
// journaled too.
func (a *Agent) Execute(ctx context.Context, raw []byte) (string, error) {
	a.mu.Lock()
	list, rp := a.approvers, a.replay
	a.mu.Unlock()
	o, err := OpenOrder(raw, a.Keys, list, a.Cfg.ID, a.now())
	if err == nil && rp == nil {
		err = errors.New("av: executed orders not loaded")
	}
	if err == nil {
		exp, _ := time.Parse(time.RFC3339, o.Expires)
		err = rp.Claim(o, exp, a.now())
	}
	if err != nil {
		_, _ = a.Journal.Append(ctx, audit.Event{Time: a.now().UTC(), Actor: "ghost-agent:" + a.Cfg.ID, Kind: "av.order.refused", RequestID: o.ID,
			Data: map[string]string{"order": o.ID, "reason": err.Error()}})
		return "", err
	}
	var approvers []string
	for _, ap := range o.Approvals {
		approvers = append(approvers, ap.Approver+"("+ap.Role+","+ap.KeyID+")")
	}
	if _, err := a.Journal.Append(ctx, audit.Event{Time: a.now().UTC(), Actor: "ghost-agent:" + a.Cfg.ID, Kind: "av.order." + o.Action, RequestID: o.ID,
		Data: map[string]string{"order": o.ID, "nonce": o.Nonce, "path": o.Path, "sha256": o.SHA256, "alert": o.Alert, "mandate": o.Mandate,
			"requester": o.Requester, "approvers": strings.Join(approvers, ",")}}); err != nil {
		// Already recorded as executed: a journal failure burns the order
		// (a new one is needed), it never runs without its trace.
		return "", fmt.Errorf("not journaled, not executed: %w", err)
	}
	qdir := filepath.Join(a.Cfg.StateDir, "quarantine")
	switch o.Action {
	case "quarantine":
		ds, err := a.scanner.ScanFile(o.Path)
		if err != nil {
			return "", err
		}
		if len(ds) == 0 || ds[0].SHA256 != o.SHA256 {
			// The file changed since the alert, or is no longer detected:
			// nothing is moved on an order that no longer fits.
			got := ""
			if len(ds) > 0 {
				got = ds[0].SHA256
			}
			return "", fmt.Errorf("the file no longer matches the order (digest %q, expected %s)", got, o.SHA256)
		}
		q, err := Quarantine(qdir, o.Path, o.ID, a.now())
		if err != nil {
			return "", err
		}
		return "quarantaine " + q.ID + " (réversible : ordre « restore »)", nil
	default:
		raw, err := os.ReadFile(filepath.Join(qdir, filepath.Base(o.Quarantine)+".json")) // #nosec G304 -- the agent's own state or quarantine directory; ids generated by the agent
		if err != nil {
			return "", err
		}
		var q Quarantined
		if err := json.Unmarshal(raw, &q); err != nil {
			return "", err
		}
		if err := Restore(qdir, q); err != nil {
			return "", err
		}
		return "restauré : " + q.Path, nil
	}
}

// Run is the agent's loop: watched folders every 30 s, integrity every
// 5 minutes, full scan every ScanEveryHours, orders as they arrive, and
// delivery of the outbox with its heartbeat.
func (a *Agent) Run(ctx context.Context) {
	watch := time.NewTicker(30 * time.Second)
	fim := time.NewTicker(5 * time.Minute)
	full := time.NewTicker(time.Duration(a.Cfg.ScanEveryHours) * time.Hour)
	defer watch.Stop()
	defer fim.Stop()
	defer full.Stop()
	done := make(chan struct{})
	go func() { defer close(done); a.Deliver(ctx, time.Minute) }()
	if what := a.startNative(ctx); what != "" {
		a.logf("collecte native : %s", what)
	}
	defer func() { <-done }()
	a.logErr("surveillance", func() error { _, err := a.WatchOnce(ctx); return err })
	for {
		select {
		case <-ctx.Done():
			return
		case <-watch.C:
			a.logErr("surveillance", func() error { _, err := a.WatchOnce(ctx); return err })
			a.orders(ctx)
		case <-fim.C:
			a.logErr("intégrité", func() error { _, err := a.CheckIntegrity(ctx); return err })
		case <-full.C:
			a.logErr("analyse complète", func() error { _, err := a.ScanNow(ctx, a.Cfg.ScanRoots); return err })
		}
	}
}

// memMiB is the memory the Go runtime holds for the agent.
func memMiB() uint64 {
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return m.Sys >> 20
}

func (a *Agent) logErr(what string, f func() error) {
	if err := f(); err != nil {
		a.logf("%s : %v", what, err)
	}
}

// Deliver sends the outbox until ctx ends: at once when events are queued,
// again after a failure (exponential backoff with jitter), and a heartbeat
// every period with the agent's counters.
func (a *Agent) Deliver(ctx context.Context, period time.Duration) {
	a.mu.Lock()
	if a.kick == nil {
		a.kick = make(chan struct{}, 1)
	}
	kick := a.kick
	a.mu.Unlock()
	hb := time.NewTicker(period)
	defer hb.Stop()
	failures := 0
	var retry <-chan time.Time
	attempt := func() {
		if a.Outbox == nil || a.Transport == nil {
			return
		}
		n, err := Flush(ctx, a.Outbox, a.Transport, 500)
		a.mu.Lock()
		if n > 0 {
			a.health.LastSent = a.now().UTC()
		}
		if err != nil && ctx.Err() == nil {
			a.health.SendErrors++
			a.health.LastError, a.health.LastErrorAt = "envoi : "+err.Error(), a.now().UTC()
		}
		a.mu.Unlock()
		if err != nil && ctx.Err() == nil {
			failures++
			d := Backoff(failures)
			a.logf("envoi vers GHOST Blue impossible (%v) : nouvel essai dans %v, %d évènement(s) en attente", err, d.Round(time.Second), a.Outbox.Counters().Pending)
			retry = time.After(d)
		} else {
			failures, retry = 0, nil
		}
		a.saveStatus()
	}
	attempt()
	for {
		select {
		case <-ctx.Done():
			return
		case <-kick:
			if retry == nil {
				attempt()
			}
		case <-retry:
			retry = nil
			attempt()
		case <-hb.C:
			a.heartbeat(ctx)
			if retry == nil {
				attempt()
			}
		}
	}
}

// heartbeat sends the agent's state directly (not through the outbox: a
// heartbeat that cannot leave is simply replaced by the next one).
func (a *Agent) heartbeat(ctx context.Context) {
	if a.Transport == nil {
		return
	}
	st := a.Status()
	now := a.now().UTC()
	attrs := map[string]string{
		"version": Version, "pending": fmt.Sprint(st.Queue.Pending), "sent": fmt.Sprint(st.Queue.Sent),
		"lost": fmt.Sprint(st.Queue.LostTotal()), "degraded": fmt.Sprint(st.Health.Degraded),
		"journal_errors": fmt.Sprint(st.Health.JournalErrors), "send_errors": fmt.Sprint(st.Health.SendErrors),
		"acknowledged": fmt.Sprint(st.Acknowledged),
		"cpu_seconds":  fmt.Sprintf("%.1f", cpuSeconds()),
		"memory_mib":   fmt.Sprint(memMiB()),
		"disk_mib":     fmt.Sprint(dirMiB(a.Cfg.StateDir)),
		"cpu_percent":  fmt.Sprintf("%.2f", a.cpuPercent(now)),
		"os":           runtime.GOOS,
	}
	for k, v := range st.Queue.Lost {
		attrs["lost_"+k] = fmt.Sprint(v)
	}
	if st.Queue.OldestPending != nil {
		attrs["oldest_pending_seconds"] = fmt.Sprint(int(now.Sub(*st.Queue.OldestPending).Seconds()))
	}
	if !st.Health.LastCollect.IsZero() {
		attrs["last_collect"] = st.Health.LastCollect.Format(time.RFC3339)
		attrs["collect_lag_seconds"] = fmt.Sprint(int(now.Sub(st.Health.LastCollect).Seconds()))
	}
	id := NewEventID()
	v1, _ := json.Marshal(map[string]any{"id": id, "time": now.Format(time.RFC3339Nano), "kind": "system", "action": "agent.heartbeat",
		"host": a.host(), "process": "ghost-agent", "attrs": attrs})
	line := "agent.heartbeat id=" + id
	for _, k := range []string{"pending", "sent", "lost", "degraded"} {
		line += " " + k + "=" + attrs[k]
	}
	if _, err := a.Transport.Send(ctx, []Record{{ID: id, Severity: 6, Line: line, Event: v1, Queued: now}}); err != nil {
		a.logf("battement de cœur non envoyé : %v", err)
	}
}

func (a *Agent) orders(ctx context.Context) {
	files, _ := filepath.Glob(filepath.Join(a.Cfg.OrdersDir, "*.json"))
	for _, f := range files {
		raw, err := os.ReadFile(f) // #nosec G304 -- orders directory of the agent
		if err != nil {
			continue
		}
		msg, err := a.Execute(ctx, raw)
		if err != nil {
			a.logf("ordre %s refusé : %v", filepath.Base(f), err)
		} else {
			a.logf("ordre %s : %s", filepath.Base(f), msg)
		}
		_ = os.Rename(f, f+".done")
	}
}

// cpuPercent is the agent's CPU use since the previous heartbeat, in
// percent of one core (B8).
func (a *Agent) cpuPercent(now time.Time) float64 {
	cpu := cpuSeconds()
	a.mu.Lock()
	defer a.mu.Unlock()
	prevCPU, prevAt := a.lastCPU, a.lastCPUAt
	a.lastCPU, a.lastCPUAt = cpu, now
	if prevAt.IsZero() || cpu < 0 || !now.After(prevAt) {
		return 0
	}
	return 100 * (cpu - prevCPU) / now.Sub(prevAt).Seconds()
}

// dirMiB is the disk space of the agent's state (outbox, ledger,
// quarantine), in MiB.
func dirMiB(dir string) int64 {
	var n int64
	_ = filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			if fi, err := d.Info(); err == nil {
				n += fi.Size()
			}
		}
		return nil
	})
	return n >> 20
}
