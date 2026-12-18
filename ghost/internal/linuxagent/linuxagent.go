// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package linuxagent is the enriched Linux collection of the GHOST agent
// (B5): processes with their parent and command line, network
// connections, kernel modules, scheduled tasks (cron, systemd timers) and
// local authentications (auth.log or secure, auditd), turned into GHOST
// v1 records after personal data is filtered.
//
// It only reads (procfs and log files under Root), never changes the host.
// Each record has a stable identifier, so a record sent twice after a lost
// acknowledgement is refused by the collector as a duplicate.
package linuxagent

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Record is one GHOST v1 record (the agent connector's format).
type Record struct {
	ID      string            `json:"id"`
	Time    string            `json:"time"`
	Kind    string            `json:"kind"`
	Action  string            `json:"action"`
	Outcome string            `json:"outcome,omitempty"`
	Host    string            `json:"host"`
	User    string            `json:"user,omitempty"`
	Process string            `json:"process,omitempty"`
	SrcIP   string            `json:"src_ip,omitempty"`
	SrcPort *int              `json:"src_port,omitempty"`
	DstIP   string            `json:"dst_ip,omitempty"`
	DstPort *int              `json:"dst_port,omitempty"`
	Message string            `json:"message,omitempty"`
	Attrs   map[string]string `json:"attrs,omitempty"`
}

// Config sets what is collected and how personal data is filtered.
type Config struct {
	Root string // filesystem root ("/" in production; a fixture in tests)
	Host string
	// PseudonymKey, when set, replaces user names with a keyed hash
	// (HMAC-SHA256, 12 hex characters): the analyst can still correlate one
	// user's events without seeing who it is.
	PseudonymKey []byte
	// MaxCmdline bounds a command line kept in a record.
	MaxCmdline int
}

// Proc is one process.
type Proc struct {
	PID, PPID int
	Start     uint64 // start time in clock ticks: (PID, Start) is unique
	Comm      string
	Exe       string
	Cmdline   string
	UID       int
}

// Conn is one TCP connection or listening socket.
type Conn struct {
	Proto, State string
	Local, Peer  string // ip:port
	UID          int
}

// Snapshot is the state seen at one collection.
type Snapshot struct {
	Procs   map[string]Proc // "pid:start"
	Conns   map[string]Conn
	Modules map[string]bool
	Tasks   map[string]string // file or unit -> digest of its content
	Users   map[int]string
}

func (c Config) path(p string) string { return filepath.Join(c.Root, p) }

// Collect reads the current state.
func (c Config) Collect() (Snapshot, error) {
	s := Snapshot{Procs: map[string]Proc{}, Conns: map[string]Conn{}, Modules: map[string]bool{}, Tasks: map[string]string{}, Users: c.users()}
	ents, err := os.ReadDir(c.path("proc"))
	if err != nil {
		return s, err
	}
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || !e.IsDir() {
			continue
		}
		if p, ok := c.proc(pid); ok {
			s.Procs[fmt.Sprintf("%d:%d", p.PID, p.Start)] = p
		}
	}
	for _, f := range []string{"tcp", "tcp6"} {
		for _, cn := range c.conns(f) {
			s.Conns[cn.Proto+" "+cn.Local+" "+cn.Peer+" "+cn.State] = cn
		}
	}
	if b, err := os.ReadFile(c.path("proc/modules")); err == nil {
		for _, ln := range strings.Split(string(b), "\n") {
			if f := strings.Fields(ln); len(f) > 0 {
				s.Modules[f[0]] = true
			}
		}
	}
	c.tasks(s.Tasks)
	return s, nil
}

func (c Config) proc(pid int) (Proc, bool) {
	dir := c.path(filepath.Join("proc", strconv.Itoa(pid)))
	st, err := os.ReadFile(filepath.Join(dir, "stat")) // #nosec G304 -- procfs under the configured root
	if err != nil {
		return Proc{}, false
	}
	// comm is in parentheses and may hold spaces: split at the last ')'.
	i, j := bytes.IndexByte(st, '('), bytes.LastIndexByte(st, ')')
	if i < 0 || j < i {
		return Proc{}, false
	}
	f := strings.Fields(string(st[j+1:]))
	if len(f) < 20 {
		return Proc{}, false
	}
	p := Proc{PID: pid, Comm: string(st[i+1 : j])}
	p.PPID, _ = strconv.Atoi(f[1])
	p.Start, _ = strconv.ParseUint(f[19], 10, 64)
	if cl, err := os.ReadFile(filepath.Join(dir, "cmdline")); err == nil { // #nosec G304 -- procfs
		p.Cmdline = strings.TrimSpace(strings.ReplaceAll(string(cl), "\x00", " "))
	}
	if exe, err := os.Readlink(filepath.Join(dir, "exe")); err == nil {
		p.Exe = exe
	}
	p.UID = -1
	if b, err := os.ReadFile(filepath.Join(dir, "status")); err == nil { // #nosec G304 -- procfs
		for _, ln := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(ln, "Uid:") {
				if f := strings.Fields(ln); len(f) > 1 {
					p.UID, _ = strconv.Atoi(f[1])
				}
			}
		}
	}
	return p, true
}

var tcpStates = map[string]string{"01": "established", "0A": "listen"}

func (c Config) conns(file string) []Conn {
	b, err := os.ReadFile(c.path("proc/net/" + file)) // #nosec G304 -- procfs
	if err != nil {
		return nil
	}
	var out []Conn
	for i, ln := range strings.Split(string(b), "\n") {
		f := strings.Fields(ln)
		if i == 0 || len(f) < 8 {
			continue
		}
		st, ok := tcpStates[f[3]]
		if !ok {
			continue
		}
		l, ok1 := hexAddr(f[1])
		r, ok2 := hexAddr(f[2])
		if !ok1 || !ok2 {
			continue
		}
		uid, _ := strconv.Atoi(f[7])
		cn := Conn{Proto: "tcp", State: st, Local: l, UID: uid}
		if st == "established" {
			cn.Peer = r
		}
		out = append(out, cn)
	}
	return out
}

// hexAddr decodes procfs "0100007F:0016" (IPv4) or 32-hex IPv6 addresses,
// stored as host-order 32-bit words.
func hexAddr(s string) (string, bool) {
	ip, port, ok := strings.Cut(s, ":")
	if !ok {
		return "", false
	}
	pn, err := strconv.ParseUint(port, 16, 16)
	if err != nil {
		return "", false
	}
	raw, err := hex.DecodeString(ip)
	if err != nil || (len(raw) != 4 && len(raw) != 16) {
		return "", false
	}
	for w := 0; w < len(raw); w += 4 {
		raw[w], raw[w+1], raw[w+2], raw[w+3] = raw[w+3], raw[w+2], raw[w+1], raw[w]
	}
	if len(raw) == 4 {
		return fmt.Sprintf("%d.%d.%d.%d:%d", raw[0], raw[1], raw[2], raw[3], pn), true
	}
	var parts []string
	for k := 0; k < 16; k += 2 {
		parts = append(parts, strconv.FormatUint(uint64(raw[k])<<8|uint64(raw[k+1]), 16))
	}
	return "[" + strings.Join(parts, ":") + "]:" + strconv.FormatUint(pn, 10), true
}

func (c Config) users() map[int]string {
	out := map[int]string{}
	b, err := os.ReadFile(c.path("etc/passwd"))
	if err != nil {
		return out
	}
	for _, ln := range strings.Split(string(b), "\n") {
		f := strings.Split(ln, ":")
		if len(f) > 2 {
			if uid, err := strconv.Atoi(f[2]); err == nil {
				out[uid] = f[0]
			}
		}
	}
	return out
}

// Scheduled tasks: cron tables and systemd timers.
var taskDirs = []string{"etc/cron.d", "etc/cron.hourly", "etc/cron.daily", "etc/cron.weekly", "etc/cron.monthly",
	"var/spool/cron", "var/spool/cron/crontabs", "etc/systemd/system", "usr/lib/systemd/system", "lib/systemd/system"}

func (c Config) tasks(out map[string]string) {
	add := func(rel string) {
		b, err := os.ReadFile(c.path(rel)) // #nosec G304 -- fixed system directories under the root
		if err != nil || len(b) > 1<<20 {
			return
		}
		sum := sha256.Sum256(b)
		out["/"+rel] = hex.EncodeToString(sum[:8])
	}
	add("etc/crontab")
	for _, d := range taskDirs {
		ents, err := os.ReadDir(c.path(d))
		if err != nil {
			continue
		}
		timers := strings.Contains(d, "systemd")
		for _, e := range ents {
			if e.IsDir() || (timers && !strings.HasSuffix(e.Name(), ".timer")) {
				continue
			}
			add(filepath.Join(d, e.Name()))
		}
	}
}

// Diff turns the changes between prev and cur into records. The first
// collection (prev empty) reports listening sockets, modules and tasks as
// an inventory, not running processes (they started before the agent).
func (c Config) Diff(prev, cur Snapshot, now time.Time) []Record {
	first := prev.Procs == nil
	var out []Record
	keys := func(m map[string]Proc) []string {
		var k []string
		for x := range m {
			k = append(k, x)
		}
		sort.Strings(k)
		return k
	}
	if !first {
		for _, k := range keys(cur.Procs) {
			if _, ok := prev.Procs[k]; ok {
				continue
			}
			p := cur.Procs[k]
			r := c.record("process", "process.start", "proc:"+k, now)
			r.Process = p.Comm
			r.User = c.user(cur.Users, p.UID)
			r.Attrs = map[string]string{"pid": strconv.Itoa(p.PID), "ppid": strconv.Itoa(p.PPID), "cmdline": c.cmdline(p.Cmdline)}
			if p.Exe != "" {
				r.Attrs["exe"] = p.Exe
			}
			if pp, ok := parent(cur.Procs, p.PPID); ok {
				r.Attrs["parent"] = pp.Comm
			}
			out = append(out, r)
		}
	}
	var ck []string
	for k := range cur.Conns {
		ck = append(ck, k)
	}
	sort.Strings(ck)
	for _, k := range ck {
		if _, ok := prev.Conns[k]; ok {
			continue
		}
		cn := cur.Conns[k]
		if first && cn.State != "listen" {
			continue
		}
		action := "network.connection"
		if cn.State == "listen" {
			action = "network.listen"
		}
		r := c.record("network", action, "conn:"+k, now)
		r.User = c.user(cur.Users, cn.UID)
		ip, port := splitHostPort(cn.Local)
		r.SrcIP, r.SrcPort = ip, port
		if cn.Peer != "" {
			r.DstIP, r.DstPort = splitHostPort(cn.Peer)
		}
		out = append(out, r)
	}
	var mk []string
	for m := range cur.Modules {
		if !prev.Modules[m] {
			mk = append(mk, m)
		}
	}
	sort.Strings(mk)
	for _, m := range mk {
		a := "kernel.module.loaded"
		if first {
			a = "kernel.module.present"
		}
		r := c.record("system", a, "mod:"+m, now)
		r.Attrs = map[string]string{"module": m}
		out = append(out, r)
	}
	for m := range prev.Modules {
		if !cur.Modules[m] {
			r := c.record("system", "kernel.module.unloaded", "modu:"+m+":"+now.Format(time.RFC3339), now)
			r.Attrs = map[string]string{"module": m}
			out = append(out, r)
		}
	}
	var tk []string
	for t := range cur.Tasks {
		tk = append(tk, t)
	}
	sort.Strings(tk)
	for _, t := range tk {
		d := cur.Tasks[t]
		old, ok := prev.Tasks[t]
		if ok && old == d {
			continue
		}
		a := "task.created"
		switch {
		case first:
			a = "task.present"
		case ok:
			a = "task.changed"
		}
		r := c.record("config", a, "task:"+t+":"+d, now)
		r.Attrs = map[string]string{"task": t, "digest": d}
		if strings.HasSuffix(t, ".timer") {
			r.Attrs["scheduler"] = "systemd"
		} else {
			r.Attrs["scheduler"] = "cron"
		}
		out = append(out, r)
	}
	return out
}

func parent(ps map[string]Proc, ppid int) (Proc, bool) {
	for _, p := range ps {
		if p.PID == ppid {
			return p, true
		}
	}
	return Proc{}, false
}

func splitHostPort(s string) (string, *int) {
	i := strings.LastIndexByte(s, ':')
	if i < 0 {
		return s, nil
	}
	p, err := strconv.Atoi(s[i+1:])
	if err != nil {
		return s[:i], nil
	}
	return strings.Trim(s[:i], "[]"), &p
}

func (c Config) record(kind, action, key string, now time.Time) Record {
	sum := sha256.Sum256([]byte(c.Host + "|" + key))
	return Record{ID: "lnx-" + hex.EncodeToString(sum[:12]), Time: now.UTC().Format(time.RFC3339Nano), Kind: kind, Action: action, Host: strings.ToLower(c.Host)}
}

// user names a uid, pseudonymized when a key is set.
func (c Config) user(users map[int]string, uid int) string {
	if uid < 0 {
		return ""
	}
	n, ok := users[uid]
	if !ok {
		n = "uid:" + strconv.Itoa(uid)
	}
	return c.Pseudonym(n)
}

// Pseudonym hides a user name behind a keyed hash; system accounts (root
// and uid < 1000 names known to be services) are kept, they are not
// personal data and the analyst needs them.
func (c Config) Pseudonym(name string) string {
	if len(c.PseudonymKey) == 0 || name == "" || name == "root" || systemAccount[name] {
		return name
	}
	m := hmac.New(sha256.New, c.PseudonymKey)
	m.Write([]byte(name))
	return "u-" + hex.EncodeToString(m.Sum(nil))[:12]
}

var systemAccount = map[string]bool{"daemon": true, "bin": true, "sys": true, "www-data": true, "nobody": true, "sshd": true,
	"systemd-network": true, "systemd-resolve": true, "messagebus": true, "syslog": true, "postgres": true, "mysql": true}

// Personal data and secrets removed from command lines and messages.
var (
	secretArg = regexp.MustCompile(`(?i)((?:--?)(?:password|passwd|pass|pwd|token|secret|api[-_]?key|access[-_]?key)(?:=|\s+))\S+`)
	secretKV  = regexp.MustCompile(`(?i)\b((?:password|passwd|pwd|token|secret|apikey|api_key|access_key|client_secret)=)[^\s&]+`)
	mysqlPass = regexp.MustCompile(`(\s-p)\S+`)
	authHdr   = regexp.MustCompile(`(?i)(authorization:\s*(?:bearer|basic)\s+)\S+`)
	urlCreds  = regexp.MustCompile(`(://[^/\s:@]+:)[^@\s/]+@`)
	email     = regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`)
)

// Filter removes secrets and e-mail addresses from free text.
func Filter(s string) string {
	s = secretArg.ReplaceAllString(s, "${1}[masqué]")
	s = secretKV.ReplaceAllString(s, "${1}[masqué]")
	s = mysqlPass.ReplaceAllString(s, "${1}[masqué]")
	s = authHdr.ReplaceAllString(s, "${1}[masqué]")
	s = urlCreds.ReplaceAllString(s, "${1}[masqué]@")
	s = email.ReplaceAllString(s, "[courriel]")
	return s
}

func (c Config) cmdline(s string) string {
	s = Filter(s)
	max := c.MaxCmdline
	if max <= 0 {
		max = 1024
	}
	if len(s) > max {
		s = s[:max]
	}
	return s
}

// Auth follows an authentication log from offset and returns the records
// of the new lines and the next offset. A log shorter than offset was
// rotated: it is read from the start.
func (c Config) Auth(rel string, offset int64, now time.Time) ([]Record, int64, error) {
	f, err := os.Open(c.path(rel)) // #nosec G304 -- fixed log path under the root
	if err != nil {
		return nil, offset, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, offset, err
	}
	if st.Size() < offset {
		offset = 0
	}
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return nil, offset, err
	}
	var out []Record
	sc := bufio.NewScanner(io.LimitReader(f, 64<<20))
	sc.Buffer(make([]byte, 0, 4096), 64<<10)
	pos := offset
	for sc.Scan() {
		ln := sc.Text()
		key := rel + ":" + strconv.FormatInt(pos, 10) + ":" + ln // stable when a line is read again
		pos += int64(len(sc.Bytes())) + 1
		if r, ok := c.authLine(ln, key, now); ok {
			out = append(out, r)
		}
	}
	return out, pos, sc.Err()
}

var (
	sshAccepted = regexp.MustCompile(`sshd\[\d+\]: Accepted (\S+) for (\S+) from (\S+) port (\d+)`)
	sshFailed   = regexp.MustCompile(`sshd\[\d+\]: Failed (\S+) for (?:invalid user )?(\S+) from (\S+) port (\d+)`)
	sudoCmd     = regexp.MustCompile(`sudo(?:\[\d+\])?:\s+(\S+) : .*COMMAND=(.*)$`)
	suOpen      = regexp.MustCompile(`su(?:\[\d+\])?: .*session opened for user (\S+) by (\S+)`)
	auditLine   = regexp.MustCompile(`type=(USER_AUTH|USER_LOGIN|USER_START) .*acct="([^"]*)".* addr=(\S+) .*res=(success|failed)`)
)

func (c Config) authLine(ln, key string, now time.Time) (Record, bool) {
	r := c.record("auth", "", "auth:"+key, now)
	switch {
	case sshAccepted.MatchString(ln):
		m := sshAccepted.FindStringSubmatch(ln)
		r.Action, r.Outcome, r.User, r.SrcIP = "ssh.login", "success", c.Pseudonym(m[2]), m[3]
		r.SrcPort = atoiPtr(m[4])
		r.Attrs = map[string]string{"method": m[1]}
	case sshFailed.MatchString(ln):
		m := sshFailed.FindStringSubmatch(ln)
		r.Action, r.Outcome, r.User, r.SrcIP = "ssh.login", "failure", c.Pseudonym(m[2]), m[3]
		r.SrcPort = atoiPtr(m[4])
		r.Attrs = map[string]string{"method": m[1]}
	case sudoCmd.MatchString(ln):
		m := sudoCmd.FindStringSubmatch(ln)
		r.Action, r.Outcome, r.User = "privilege.sudo", "success", c.Pseudonym(m[1])
		r.Attrs = map[string]string{"command": c.cmdline(m[2])}
	case suOpen.MatchString(ln):
		m := suOpen.FindStringSubmatch(ln)
		r.Action, r.Outcome, r.User = "privilege.su", "success", c.Pseudonym(m[2])
		r.Attrs = map[string]string{"target": c.Pseudonym(m[1])}
	case auditLine.MatchString(ln):
		m := auditLine.FindStringSubmatch(ln)
		r.Action, r.User = "audit."+strings.ToLower(m[1]), c.Pseudonym(m[2])
		if m[3] != "?" {
			r.SrcIP = m[3]
		}
		r.Outcome = "success"
		if m[4] == "failed" {
			r.Outcome = "failure"
		}
	default:
		return Record{}, false
	}
	return r, true
}

func atoiPtr(s string) *int {
	v, err := strconv.Atoi(s)
	if err != nil {
		return nil
	}
	return &v
}

// AuthLogs are the authentication logs looked for, by distribution
// family: Debian and Ubuntu (auth.log), RHEL, Rocky, Alma, Fedora and
// SUSE (secure), and auditd everywhere it runs.
var AuthLogs = []string{"var/log/auth.log", "var/log/secure", "var/log/audit/audit.log"}
