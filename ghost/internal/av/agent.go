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
	Send    func(lines []string) error // to Blue; nil: printed only
	Log     func(string)
	Now     func() time.Time

	mu      sync.Mutex
	scanner *Scanner
	pack    int64
	seen    map[string]time.Time // watched file -> mtime scanned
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
	a.mu.Lock()
	a.scanner = s
	a.mu.Unlock()
	return nil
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

func (a *Agent) report(ctx context.Context, ds []Detection) {
	if len(ds) == 0 {
		return
	}
	var lines []string
	sl := Syslog{}
	for _, d := range ds {
		_, _ = a.Journal.Append(ctx, audit.Event{Time: a.now().UTC(), Actor: "ghost-agent:" + a.Cfg.ID, Kind: "av.detection",
			Data: map[string]string{"path": d.Path, "sha256": d.SHA256, "name": d.Name, "kind": d.Kind}})
		lines = append(lines, sl.Line(2, DetectionLine(d), a.now()))
		a.logf("DÉTECTION %s : %s (%s)", d.Path, d.Name, d.Kind)
	}
	if a.Send != nil {
		if err := a.Send(lines); err != nil {
			a.logf("envoi vers Blue impossible : %v", err)
		}
	}
}

// ScanNow scans paths on demand.
func (a *Agent) ScanNow(ctx context.Context, paths []string) Report {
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
	a.report(ctx, all.Detections)
	return all
}

// WatchOnce scans the files of the watched folders that are new or
// changed since the last pass.
func (a *Agent) WatchOnce(ctx context.Context) []Detection {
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
	a.report(ctx, out)
	return out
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
	var lines []string
	sl := Syslog{}
	for _, c := range ch {
		_, _ = a.Journal.Append(ctx, audit.Event{Time: a.now().UTC(), Actor: "ghost-agent:" + a.Cfg.ID, Kind: "av.fim.change", Data: map[string]string{"path": c.Path, "what": c.What}})
		lines = append(lines, sl.Line(4, ChangeLine(c), a.now()))
	}
	if a.Send != nil {
		_ = a.Send(lines)
	}
	return ch, nil
}

// Execute runs an approved order: verified, journaled, then done.
func (a *Agent) Execute(ctx context.Context, raw []byte) (string, error) {
	o, err := OpenOrder(raw, a.Keys, a.Cfg.ID, a.now())
	if err != nil {
		return "", err
	}
	var approvers []string
	for _, ap := range o.Approvals {
		approvers = append(approvers, ap.Approver)
	}
	if _, err := a.Journal.Append(ctx, audit.Event{Time: a.now().UTC(), Actor: "ghost-agent:" + a.Cfg.ID, Kind: "av.order." + o.Action, RequestID: o.ID,
		Data: map[string]string{"order": o.ID, "path": o.Path, "sha256": o.SHA256, "alert": o.Alert, "requester": o.Requester, "approvers": strings.Join(approvers, ",")}}); err != nil {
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
		raw, err := os.ReadFile(filepath.Join(qdir, filepath.Base(o.Quarantine)+".json"))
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
// 5 minutes, full scan every ScanEveryHours, orders as they arrive.
func (a *Agent) Run(ctx context.Context) {
	watch := time.NewTicker(30 * time.Second)
	fim := time.NewTicker(5 * time.Minute)
	full := time.NewTicker(time.Duration(a.Cfg.ScanEveryHours) * time.Hour)
	defer watch.Stop()
	defer fim.Stop()
	defer full.Stop()
	a.WatchOnce(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-watch.C:
			a.WatchOnce(ctx)
			a.orders(ctx)
		case <-fim.C:
			if _, err := a.CheckIntegrity(ctx); err != nil {
				a.logf("intégrité : %v", err)
			}
		case <-full.C:
			a.ScanNow(ctx, a.Cfg.ScanRoots)
		}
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
