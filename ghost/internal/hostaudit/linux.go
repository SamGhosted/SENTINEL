// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package hostaudit

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// readFile reads at most max bytes of a file under the root. It never
// follows the caller into unbounded data.
func (c *collector) readFile(p string, max int64) ([]byte, error) {
	f, err := os.Open(c.path(p)) // #nosec G304 -- fixed, well-known paths under the configured root; read-only
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return io.ReadAll(io.LimitReader(f, max))
}

// lines streams the lines of a file under the root, bounded in bytes.
func (c *collector) lines(p string, fn func(string) bool) error {
	f, err := os.Open(c.path(p)) // #nosec G304 -- fixed, well-known paths under the configured root; read-only
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(io.LimitReader(f, maxFileBytes))
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for sc.Scan() {
		if c.ctx.Err() != nil || !fn(sc.Text()) {
			return nil
		}
	}
	return sc.Err()
}

func (c *collector) usersGroups(rep *Report, add func(Section)) {
	c.uids = map[int]string{}
	us := Section{Name: "users", Status: StatusOK}
	err := c.lines("/etc/passwd", func(l string) bool {
		f := strings.Split(l, ":")
		if len(f) < 7 || strings.HasPrefix(l, "#") {
			return true
		}
		uid, e1 := strconv.Atoi(f[2])
		gid, e2 := strconv.Atoi(f[3])
		if e1 != nil || e2 != nil || f[0] == "" {
			return true
		}
		if _, dup := c.uids[uid]; !dup {
			c.uids[uid] = oneLine(f[0])
		}
		if len(rep.Users) >= c.opt.MaxEntries {
			us.Status, us.Note = StatusPartial, cutNote
			return false
		}
		// f[1] (password field) and f[4] (comment) are deliberately dropped.
		rep.Users = append(rep.Users, User{Name: oneLine(f[0]), UID: uid, GID: gid,
			Home: oneLine(f[5]), Shell: oneLine(f[6]), LoginShell: loginShell(f[6])})
		return true
	})
	if err != nil {
		us.Status, us.Note = StatusUnavailable, "/etc/passwd not readable"
	}
	us.Count = len(rep.Users)
	gs := Section{Name: "groups", Status: StatusOK}
	err = c.lines("/etc/group", func(l string) bool {
		f := strings.Split(l, ":")
		if len(f) < 4 || strings.HasPrefix(l, "#") {
			return true
		}
		gid, e := strconv.Atoi(f[2])
		if e != nil || f[0] == "" {
			return true
		}
		if len(rep.Groups) >= c.opt.MaxEntries {
			gs.Status, gs.Note = StatusPartial, cutNote
			return false
		}
		g := Group{Name: oneLine(f[0]), GID: gid, Members: []string{}}
		for _, m := range strings.Split(f[3], ",") {
			if m = oneLine(m); m != "" {
				g.Members = append(g.Members, m)
			}
		}
		rep.Groups = append(rep.Groups, g)
		return true
	})
	if err != nil {
		gs.Status, gs.Note = StatusUnavailable, "/etc/group not readable"
	}
	gs.Count = len(rep.Groups)
	// One section name for both: the report keeps "users-groups".
	st := us
	if gs.Status != StatusOK && st.Status == StatusOK {
		st.Status, st.Note = gs.Status, gs.Note
	}
	st.Name, st.Count = "users-groups", us.Count+gs.Count
	add(st)
}

func loginShell(sh string) bool {
	b := filepath.Base(sh)
	return sh != "" && b != "nologin" && b != "false" && b != "sync" && b != "shutdown" && b != "halt"
}

func (c *collector) userName(uid int) string {
	if n, ok := c.uids[uid]; ok {
		return n
	}
	return "uid:" + strconv.Itoa(uid)
}

func (c *collector) processes(rep *Report, add func(Section)) {
	st := Section{Name: "processes", Status: StatusOK}
	ents, err := os.ReadDir(c.path("/proc"))
	if err != nil {
		add(Section{Name: "processes", Status: StatusUnavailable, Note: "/proc not readable"})
		return
	}
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 0 {
			continue
		}
		if c.ctx.Err() != nil {
			break
		}
		if len(rep.Processes) >= c.opt.MaxEntries {
			st.Status, st.Note = StatusPartial, cutNote
			break
		}
		b, err := c.readFile("/proc/"+e.Name()+"/stat", 4096)
		if err != nil {
			continue // the process ended, or is not readable
		}
		name, ppid, ok := parseStat(string(b))
		if !ok {
			continue
		}
		p := Process{PID: pid, PPID: ppid, Name: oneLine(name)}
		if sb, err := c.readFile("/proc/"+e.Name()+"/status", 8192); err == nil {
			if uid, ok := statusUID(string(sb)); ok {
				p.User = c.userName(uid)
			}
		}
		rep.Processes = append(rep.Processes, p)
	}
	st.Count = len(rep.Processes)
	add(st)
}

// parseStat extracts the command name and the parent pid from a
// /proc/<pid>/stat line. The name sits between the first "(" and the last
// ")" (it may contain spaces and parentheses).
func parseStat(s string) (name string, ppid int, ok bool) {
	l, r := strings.IndexByte(s, '('), strings.LastIndexByte(s, ')')
	if l < 0 || r < l {
		return "", 0, false
	}
	f := strings.Fields(s[r+1:])
	if len(f) < 2 {
		return "", 0, false
	}
	pp, err := strconv.Atoi(f[1])
	if err != nil {
		return "", 0, false
	}
	return s[l+1 : r], pp, true
}

func statusUID(s string) (int, bool) {
	for _, l := range strings.Split(s, "\n") {
		if rest, ok := strings.CutPrefix(l, "Uid:"); ok {
			if f := strings.Fields(rest); len(f) > 0 {
				if n, err := strconv.Atoi(f[0]); err == nil {
					return n, true
				}
			}
		}
	}
	return 0, false
}

type rawSocket struct {
	proto string
	addr  netip.Addr
	port  int
	uid   int
	inode uint64
}

func (c *collector) sockets(rep *Report, add func(Section)) {
	st := Section{Name: "sockets", Status: StatusOK}
	var raws []rawSocket
	readAny := false
	for _, t := range []struct {
		file, proto string
		listenState string
	}{
		{"/proc/net/tcp", "tcp", "0A"}, {"/proc/net/tcp6", "tcp6", "0A"},
		{"/proc/net/udp", "udp", "07"}, {"/proc/net/udp6", "udp6", "07"},
	} {
		first := true
		err := c.lines(t.file, func(l string) bool {
			if first { // header
				first = false
				return true
			}
			f := strings.Fields(l)
			if len(f) < 10 || f[3] != t.listenState {
				return true
			}
			if t.listenState == "07" && !allZeroRemote(f[2]) {
				return true // a connected datagram socket is not a listener
			}
			addr, port, ok := parseHexEndpoint(f[1])
			if !ok {
				return true
			}
			uid, _ := strconv.Atoi(f[7])
			inode, _ := strconv.ParseUint(f[9], 10, 64)
			if len(raws) >= c.opt.MaxEntries {
				st.Status, st.Note = StatusPartial, cutNote
				return false
			}
			raws = append(raws, rawSocket{t.proto, addr, port, uid, inode})
			return true
		})
		if err == nil {
			readAny = true
		}
	}
	if !readAny {
		add(Section{Name: "sockets", Status: StatusUnavailable, Note: "/proc/net not readable"})
		return
	}
	owners, ownersPartial := c.socketOwners(raws)
	if ownersPartial && st.Status == StatusOK {
		st.Status, st.Note = StatusPartial, "owning process not visible for every socket (run as administrator to see all)"
	}
	for _, r := range raws {
		s := Socket{Protocol: r.proto, Address: r.addr.String(), Port: r.port, Scope: scopeOf(r.addr), User: c.userName(r.uid)}
		if o, ok := owners[r.inode]; ok {
			oo := o
			s.Owner = &oo
		}
		rep.Sockets = append(rep.Sockets, s)
	}
	st.Count = len(rep.Sockets)
	add(st)
}

func allZeroRemote(s string) bool { return strings.Trim(s, "0:") == "" }

func scopeOf(a netip.Addr) string {
	switch {
	case a.IsUnspecified():
		return "all-interfaces"
	case a.IsLoopback():
		return "loopback"
	}
	return "specific"
}

// parseHexEndpoint decodes "0100007F:0016" (IPv4) or the 32-digit IPv6 form
// of /proc/net: each 32-bit word is written in host (little-endian) order.
func parseHexEndpoint(s string) (netip.Addr, int, bool) {
	h, p, ok := strings.Cut(s, ":")
	if !ok {
		return netip.Addr{}, 0, false
	}
	port, err := strconv.ParseUint(p, 16, 16)
	if err != nil {
		return netip.Addr{}, 0, false
	}
	b, err := hex.DecodeString(h)
	if err != nil || (len(b) != 4 && len(b) != 16) {
		return netip.Addr{}, 0, false
	}
	for i := 0; i+4 <= len(b); i += 4 {
		b[i], b[i+1], b[i+2], b[i+3] = b[i+3], b[i+2], b[i+1], b[i]
	}
	a, ok := netip.AddrFromSlice(b)
	if !ok {
		return netip.Addr{}, 0, false
	}
	return a, int(port), true
}

// socketOwners maps socket inodes to processes by reading the target of the
// descriptors links in /proc/<pid>/fd (names only: "socket:[inode]"). Other
// users' descriptors are not readable without administrator rights.
func (c *collector) socketOwners(raws []rawSocket) (map[uint64]Owner, bool) {
	want := map[uint64]bool{}
	for _, r := range raws {
		if r.inode != 0 {
			want[r.inode] = true
		}
	}
	owners := map[uint64]Owner{}
	if len(want) == 0 {
		return owners, false
	}
	ents, err := os.ReadDir(c.path("/proc"))
	if err != nil {
		return owners, true
	}
	const maxFDsPerProcess = 4096
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 0 {
			continue
		}
		if c.ctx.Err() != nil || len(owners) == len(want) {
			break
		}
		dir := c.path("/proc/" + e.Name() + "/fd")
		fds, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		var name, user string
		loaded := false
		for i, fd := range fds {
			if i >= maxFDsPerProcess {
				break
			}
			target, err := os.Readlink(filepath.Join(dir, fd.Name()))
			if err != nil || !strings.HasPrefix(target, "socket:[") {
				continue
			}
			ino, err := strconv.ParseUint(strings.TrimSuffix(strings.TrimPrefix(target, "socket:["), "]"), 10, 64)
			if err != nil || !want[ino] {
				continue
			}
			if _, seen := owners[ino]; seen {
				continue
			}
			if !loaded {
				loaded = true
				if b, err := c.readFile("/proc/"+e.Name()+"/stat", 4096); err == nil {
					if n, _, ok := parseStat(string(b)); ok {
						name = oneLine(n)
					}
				}
				if sb, err := c.readFile("/proc/"+e.Name()+"/status", 8192); err == nil {
					if uid, ok := statusUID(string(sb)); ok {
						user = c.userName(uid)
					}
				}
			}
			owners[ino] = Owner{PID: pid, Process: name, User: user}
		}
	}
	return owners, len(owners) < len(want)
}

func (c *collector) services(rep *Report, add func(Section)) {
	st := Section{Name: "services", Status: StatusOK}
	seen := map[string]bool{}
	dirs, err := filepath.Glob(c.path("/etc/systemd/system/*.wants"))
	if err != nil || len(dirs) == 0 {
		if _, serr := os.Stat(c.path("/etc/systemd/system")); serr != nil {
			add(Section{Name: "services", Status: StatusUnavailable, Note: "no systemd unit directory (other init system or container)"})
			return
		}
	}
	for _, d := range dirs {
		ents, err := os.ReadDir(d)
		if err != nil {
			continue
		}
		for _, e := range ents {
			n := e.Name()
			if !strings.HasSuffix(n, ".service") || seen[n] {
				continue
			}
			if len(rep.Services) >= c.opt.MaxEntries {
				st.Status, st.Note = StatusPartial, cutNote
				break
			}
			seen[n] = true
			rep.Services = append(rep.Services, oneLine(n))
		}
	}
	sort.Strings(rep.Services)
	st.Count = len(rep.Services)
	add(st)
}

func (c *collector) packages(rep *Report, add func(Section)) {
	st := Section{Name: "packages", Status: StatusUnavailable, Note: "no readable package manager database (dpkg, apk, rpm)"}
	found := false
	limit := c.opt.MaxEntries
	cut := false
	push := func(p Package) bool {
		if len(rep.Packages) >= limit {
			cut = true
			return false
		}
		rep.Packages = append(rep.Packages, p)
		return true
	}
	if _, err := os.Stat(c.path("/var/lib/dpkg/status")); err == nil {
		found = c.dpkg(push) || found
	}
	if _, err := os.Stat(c.path("/lib/apk/db/installed")); err == nil {
		found = c.apk(push) || found
	}
	if c.rpmAvailable() {
		found = c.rpm(push) || found
	}
	if found {
		st.Status, st.Note = StatusOK, ""
		if cut {
			st.Status, st.Note = StatusPartial, cutNote
		}
	}
	st.Count = len(rep.Packages)
	add(st)
}

// dpkg reads /var/lib/dpkg/status: name, version, architecture of the
// packages whose status is installed. Descriptions and maintainers are
// ignored.
func (c *collector) dpkg(push func(Package) bool) bool {
	var name, ver, arch, status string
	flush := func() bool {
		ok := true
		if name != "" && ver != "" && strings.HasSuffix(status, " installed") && strings.HasPrefix(status, "install ") {
			ok = push(Package{Manager: "dpkg", Name: oneLine(name), Version: oneLine(ver), Arch: oneLine(arch)})
		}
		name, ver, arch, status = "", "", "", ""
		return ok
	}
	err := c.lines("/var/lib/dpkg/status", func(l string) bool {
		if l == "" {
			return flush()
		}
		if l[0] == ' ' || l[0] == '\t' {
			return true // continuation (long description)
		}
		k, v, ok := strings.Cut(l, ":")
		if !ok {
			return true
		}
		v = strings.TrimSpace(v)
		switch k {
		case "Package":
			name = v
		case "Version":
			ver = v
		case "Architecture":
			arch = v
		case "Status":
			status = v
		}
		return true
	})
	flush()
	return err == nil
}

// apk reads /lib/apk/db/installed (records of "P:name", "V:version",
// "A:arch" lines separated by a blank line).
func (c *collector) apk(push func(Package) bool) bool {
	var name, ver, arch string
	flush := func() bool {
		ok := true
		if name != "" && ver != "" {
			ok = push(Package{Manager: "apk", Name: oneLine(name), Version: oneLine(ver), Arch: oneLine(arch)})
		}
		name, ver, arch = "", "", ""
		return ok
	}
	err := c.lines("/lib/apk/db/installed", func(l string) bool {
		switch {
		case l == "":
			return flush()
		case strings.HasPrefix(l, "P:"):
			name = l[2:]
		case strings.HasPrefix(l, "V:"):
			ver = l[2:]
		case strings.HasPrefix(l, "A:"):
			arch = l[2:]
		}
		return true
	})
	flush()
	return err == nil
}

func (c *collector) rpmAvailable() bool {
	if c.opt.RunRPM != nil {
		return true
	}
	if c.opt.Root != "/" && c.opt.Root != "" {
		return false
	}
	_, err := exec.LookPath("rpm")
	return err == nil
}

// rpm asks the rpm database through ONE fixed, read-only query. The output is
// bounded and parsed as tab separated name, version-release and arch.
func (c *collector) rpm(push func(Package) bool) bool {
	run := c.opt.RunRPM
	if run == nil {
		run = runRPM
	}
	out, err := run(c.ctx)
	if err != nil {
		return false
	}
	for _, l := range strings.Split(string(out), "\n") {
		f := strings.Split(l, "\t")
		if len(f) < 2 || f[0] == "" {
			continue
		}
		p := Package{Manager: "rpm", Name: oneLine(f[0]), Version: oneLine(f[1])}
		if len(f) > 2 {
			p.Arch = oneLine(f[2])
		}
		if !push(p) {
			break
		}
	}
	return true
}

func runRPM(ctx context.Context) ([]byte, error) {
	// Constant program and arguments: nothing from the machine or the
	// operator reaches the command line. rpm -qa only queries.
	cmd := exec.CommandContext(ctx, "rpm", "-qa", "--queryformat", `%{NAME}\t%{VERSION}-%{RELEASE}\t%{ARCH}\n`) // #nosec G204 -- constant read-only query
	var buf bytes.Buffer
	cmd.Stdout = &limitedWriter{w: &buf, left: maxFileBytes}
	if err := cmd.Run(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

type limitedWriter struct {
	w    *bytes.Buffer
	left int
}

func (l *limitedWriter) Write(p []byte) (int, error) {
	if len(p) > l.left {
		return 0, errors.New("output bound reached")
	}
	l.left -= len(p)
	return l.w.Write(p)
}
