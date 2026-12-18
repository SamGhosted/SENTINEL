// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package forensics

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"github.com/SamGhosted/SENTINEL/ghost/internal/pqtls"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
	"golang.org/x/crypto/ssh"
)

// Artefact is one thing GHOST reads on a machine. The list is fixed by
// GHOST: a collection cannot be turned into running arbitrary commands.
type Artefact struct {
	Name    string `json:"name"`
	OS      string `json:"os"`
	Path    string `json:"path,omitempty"`    // file read (cat)
	Command string `json:"command,omitempty"` // read-only command
	Parser  string `json:"parser"`            // timeline parser
	Effect  string `json:"effect"`            // effect on the examined machine
}

const (
	effectRead = "lecture seule ; l'heure de dernier accès (atime) peut être mise à jour si le système de fichiers n'est pas monté en noatime ou relatime"
	effectCmd  = "lancement d'un processus de lecture (visible dans la liste des processus et, selon l'audit du système, dans ses journaux)"
)

// LinuxArtefacts are collected from a Linux machine (SSH, agent or a
// mounted image read only).
var LinuxArtefacts = []Artefact{
	{Name: "passwd", OS: "linux", Path: "/etc/passwd", Parser: "passwd", Effect: effectRead},
	{Name: "group", OS: "linux", Path: "/etc/group", Parser: "none", Effect: effectRead},
	{Name: "auth.log", OS: "linux", Path: "/var/log/auth.log", Parser: "syslog", Effect: effectRead},
	{Name: "secure", OS: "linux", Path: "/var/log/secure", Parser: "syslog", Effect: effectRead},
	{Name: "syslog", OS: "linux", Path: "/var/log/syslog", Parser: "syslog", Effect: effectRead},
	{Name: "crontab", OS: "linux", Path: "/etc/crontab", Parser: "cron", Effect: effectRead},
	{Name: "cron.d", OS: "linux", Command: "for f in /etc/cron.d/* /var/spool/cron/crontabs/* /var/spool/cron/*; do [ -f \"$f\" ] && echo \"### $f $(stat -c %Y \"$f\")\" && cat \"$f\"; done", Parser: "cron", Effect: effectCmd},
	{Name: "authorized_keys", OS: "linux", Command: "for f in /root/.ssh/authorized_keys /home/*/.ssh/authorized_keys; do [ -f \"$f\" ] && echo \"### $f $(stat -c %Y \"$f\")\" && cat \"$f\"; done", Parser: "keys", Effect: effectCmd},
	{Name: "shell_history", OS: "linux", Command: "for f in /root/.bash_history /home/*/.bash_history /root/.zsh_history /home/*/.zsh_history; do [ -f \"$f\" ] && echo \"### $f $(stat -c %Y \"$f\")\" && cat \"$f\"; done", Parser: "history", Effect: effectCmd},
	{Name: "last", OS: "linux", Command: "last -F -w -x 2>/dev/null | head -n 5000", Parser: "last", Effect: effectCmd},
	{Name: "processes", OS: "linux", Command: "ps -eo pid,ppid,user,lstart,args --no-headers", Parser: "ps", Effect: effectCmd},
	{Name: "connections", OS: "linux", Command: "ss -tunap 2>/dev/null", Parser: "none", Effect: effectCmd},
	{Name: "modules", OS: "linux", Path: "/proc/modules", Parser: "none", Effect: effectRead},
	{Name: "services", OS: "linux", Command: "systemctl list-units --type=service --all --no-pager --plain 2>/dev/null; systemctl list-timers --all --no-pager 2>/dev/null", Parser: "none", Effect: effectCmd},
	{Name: "recent_binaries", OS: "linux", Command: "find /bin /sbin /usr/bin /usr/sbin /usr/local/bin /usr/local/sbin -xdev -type f -mtime -30 -printf '%T@ %p\\n' 2>/dev/null | sort -n | tail -n 2000", Parser: "mtime", Effect: effectCmd},
	{Name: "tmp_files", OS: "linux", Command: "find /tmp /var/tmp /dev/shm -xdev -type f -mtime -30 -printf '%T@ %s %p\\n' 2>/dev/null | sort -n | tail -n 2000", Parser: "mtime", Effect: effectCmd},
}

// WindowsArtefacts are produced by collectors/collect-forensic-windows.ps1
// (agent or WinRM), read only; the hives and Amcache are copied through
// a Volume Shadow Copy, never from the live files.
var WindowsArtefacts = []Artefact{
	{Name: "security_events", OS: "windows", Path: "events-security.jsonl", Parser: "winevent", Effect: effectCmd},
	{Name: "system_events", OS: "windows", Path: "events-system.jsonl", Parser: "winevent", Effect: effectCmd},
	{Name: "powershell_events", OS: "windows", Path: "events-powershell.jsonl", Parser: "winevent", Effect: effectCmd},
	{Name: "scheduled_tasks", OS: "windows", Path: "tasks.jsonl", Parser: "wintask", Effect: effectCmd},
	{Name: "services", OS: "windows", Path: "services.jsonl", Parser: "none", Effect: effectCmd},
	{Name: "prefetch", OS: "windows", Path: "prefetch.jsonl", Parser: "winfile", Effect: effectRead},
	{Name: "lnk", OS: "windows", Path: "lnk.jsonl", Parser: "winfile", Effect: effectRead},
	{Name: "shadow_copies", OS: "windows", Path: "shadows.jsonl", Parser: "none", Effect: effectCmd},
	{Name: "hives", OS: "windows", Path: "hives.zip", Parser: "none", Effect: "copie des ruches SAM, SYSTEM, SOFTWARE, NTUSER.DAT et Amcache.hve depuis une copie fantôme (VSS) créée puis supprimée par le collecteur"},
}

// Source reads an artefact.
type Source interface {
	Host() string
	Read(ctx context.Context, a Artefact) ([]byte, error)
}

// MaxArtefact bounds an artefact read.
const MaxArtefact = 256 << 20

// DirSource reads artefacts under a root: a disk image mounted read only,
// or the output directory of the Windows collector.
type DirSource struct {
	Name string
	Root string
}

func (d DirSource) Host() string { return d.Name }

func (d DirSource) Read(_ context.Context, a Artefact) ([]byte, error) {
	if a.Path == "" {
		return nil, errors.New("forensics: this artefact needs a live machine (command)")
	}
	p := filepath.Join(d.Root, filepath.FromSlash(strings.TrimPrefix(a.Path, "/")))
	if rel, err := filepath.Rel(d.Root, p); err != nil || strings.HasPrefix(rel, "..") {
		return nil, errors.New("forensics: artefact path escapes the root")
	}
	f, err := os.Open(p) // #nosec G304 -- fixed artefact path under the given root
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return readAllLimited(f, MaxArtefact)
}

// SSHSource reads artefacts over SSH with a read-only account; the host
// key is pinned and the connection goes through GHOST's dialer (scope).
type SSHSource struct {
	Name    string
	Addr    string
	Dial    func(ctx context.Context, network, addr string) (net.Conn, error)
	User    string
	Auth    []ssh.AuthMethod
	HostKey ssh.PublicKey
	Timeout time.Duration
}

func (s SSHSource) Host() string { return s.Name }

func shellQuote(p string) string { return "'" + strings.ReplaceAll(p, "'", `'\''`) + "'" }

func (s SSHSource) Read(ctx context.Context, a Artefact) ([]byte, error) {
	if s.HostKey == nil || s.Dial == nil || s.User == "" || len(s.Auth) == 0 {
		return nil, errors.New("forensics: SSH source needs a pinned host key, a dialer and credentials")
	}
	cmd := a.Command
	if a.Path != "" {
		cmd = "cat -- " + shellQuote(a.Path)
	}
	t := s.Timeout
	if t <= 0 {
		t = 60 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, t)
	defer cancel()
	conn, err := s.Dial(ctx, "tcp", s.Addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	cc, chans, reqs, err := ssh.NewClientConn(conn, s.Addr, pqtls.SSH(&ssh.ClientConfig{User: s.User, Auth: s.Auth, HostKeyCallback: ssh.FixedHostKey(s.HostKey), Timeout: t}))
	if err != nil {
		return nil, err
	}
	cl := ssh.NewClient(cc, chans, reqs)
	defer cl.Close()
	sess, err := cl.NewSession()
	if err != nil {
		return nil, err
	}
	defer sess.Close()
	out, err := sess.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := sess.Start(cmd); err != nil {
		return nil, err
	}
	b, err := readAllLimited(out, MaxArtefact)
	if err != nil {
		return nil, err
	}
	if err := sess.Wait(); err != nil && len(b) == 0 {
		return nil, err
	}
	return b, nil
}

// Decision is the administrator's explicit decision to collect.
type Decision struct {
	Case   string
	Admin  string
	Reason string
	// Scope: the artefacts allowed (names); empty means the full list.
	Scope []string
}

// Collected is the result of a collection.
type Collected struct {
	Items   []Item            `json:"items"`
	Missing map[string]string `json:"missing"` // artefact -> reason
}

// Collect reads the artefacts on a source and puts each in the locker.
// The decision is journaled before anything is read (fail closed).
func Collect(ctx context.Context, l *Locker, src Source, arts []Artefact, d Decision, tool string) (Collected, error) {
	if !caseRe.MatchString(d.Case) || d.Admin == "" || strings.TrimSpace(d.Reason) == "" {
		return Collected{}, errors.New("forensics: a collection needs a case, an administrator and a reason")
	}
	allowed := map[string]bool{}
	for _, s := range d.Scope {
		allowed[s] = true
	}
	var names []string
	var sel []Artefact
	for _, a := range arts {
		if len(allowed) == 0 || allowed[a.Name] {
			sel = append(sel, a)
			names = append(names, a.Name)
		}
	}
	if _, err := l.journal.Append(ctx, audit.Event{Time: l.now().UTC(), Actor: d.Admin, Kind: "forensics.collect", RequestID: d.Case,
		Data: map[string]string{"case": d.Case, "host": src.Host(), "reason": d.Reason, "artefacts": strings.Join(names, ","), "tool": tool}}); err != nil {
		return Collected{}, fmt.Errorf("forensics: decision not journaled, nothing collected: %w", err)
	}
	out := Collected{Missing: map[string]string{}}
	for _, a := range sel {
		b, err := src.Read(ctx, a)
		if err != nil {
			out.Missing[a.Name] = err.Error()
			continue
		}
		if len(bytes.TrimSpace(b)) == 0 {
			out.Missing[a.Name] = "vide"
			continue
		}
		origin := src.Host() + ":" + a.Path
		if a.Path == "" {
			origin = src.Host() + ": " + a.Command
		}
		it, err := l.Acquire(ctx, Item{Case: d.Case, Kind: KindArtefact, Name: a.Name, Origin: origin, Author: d.Admin, Tool: tool, Effect: a.Effect, Parser: a.Parser}, b)
		if err != nil {
			return out, err
		}
		out.Items = append(out.Items, it)
	}
	return out, nil
}

// ArtefactByName finds an artefact definition.
func ArtefactByName(name string) (Artefact, bool) {
	for _, a := range append(append([]Artefact{}, LinuxArtefacts...), WindowsArtefacts...) {
		if a.Name == name {
			return a, true
		}
	}
	return Artefact{}, false
}

// CollectorDir reads the output of the collectors run on the machine by
// its administrator or the agent (collectors/collect-forensic-*.sh/.ps1):
// one file per artefact, "<name>.out" for Linux, the JSONL files for
// Windows.
type CollectorDir struct {
	Name string
	Root string
}

func (c CollectorDir) Host() string { return c.Name }

func (c CollectorDir) Read(_ context.Context, a Artefact) ([]byte, error) {
	name := a.Name + ".out"
	if a.OS == "windows" {
		name = a.Path
	}
	if strings.ContainsAny(name, `/\`) {
		return nil, errors.New("forensics: bad artefact name")
	}
	f, err := os.Open(filepath.Join(c.Root, name)) // #nosec G304 -- fixed artefact name under the given directory
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return readAllLimited(f, MaxArtefact)
}
