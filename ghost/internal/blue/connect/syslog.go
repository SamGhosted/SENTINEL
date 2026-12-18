// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package connect

import (
	"regexp"
	"strconv"
	"strings"
	"time"
)

// syslogMsg is a parsed syslog line.
type syslogMsg struct {
	facility, severity int
	time               time.Time
	host, app, msg     string
}

var (
	pri5424 = regexp.MustCompile(`^<([0-9]{1,3})>1 (\S+) (\S+) (\S+) (\S+) (\S+) (-|\[.*?\])(?: (.*))?$`)
	pri3164 = regexp.MustCompile(`^<([0-9]{1,3})>([A-Z][a-z]{2} [ 0-9][0-9] [0-9]{2}:[0-9]{2}:[0-9]{2}) (\S+) ([^:\[\s]+)(?:\[[0-9]+\])?: ?(.*)$`)
)

// parseSyslog reads an RFC 5424 or RFC 3164 line. RFC 3164 carries no year
// nor zone: the reception time gives them (UTC).
func parseSyslog(line string, now time.Time) (syslogMsg, bool) {
	line = strings.TrimRight(line, "\r\n")
	if m := pri5424.FindStringSubmatch(line); m != nil {
		p, ok := parsePri(m[1])
		if !ok {
			return syslogMsg{}, false
		}
		t := now
		if m[2] != "-" {
			v, err := time.Parse(time.RFC3339Nano, m[2])
			if err != nil {
				return syslogMsg{}, false
			}
			t = v
		}
		msg := strings.TrimPrefix(m[8], "\ufeff") // BOM allowed by RFC 5424
		return syslogMsg{facility: p / 8, severity: p % 8, time: t, host: nil5424(m[3]), app: nil5424(m[4]), msg: msg}, true
	}
	if m := pri3164.FindStringSubmatch(line); m != nil {
		p, ok := parsePri(m[1])
		if !ok {
			return syslogMsg{}, false
		}
		v, err := time.Parse("Jan _2 15:04:05", m[2])
		if err != nil {
			return syslogMsg{}, false
		}
		t := time.Date(now.Year(), v.Month(), v.Day(), v.Hour(), v.Minute(), v.Second(), 0, time.UTC)
		if t.After(now.Add(24 * time.Hour)) { // December line read in January
			t = t.AddDate(-1, 0, 0)
		}
		return syslogMsg{facility: p / 8, severity: p % 8, time: t, host: m[3], app: m[4], msg: m[5]}, true
	}
	return syslogMsg{}, false
}

func parsePri(s string) (int, bool) {
	p, err := strconv.Atoi(s)
	return p, err == nil && p >= 0 && p <= 191
}

func nil5424(s string) string {
	if s == "-" {
		return ""
	}
	return s
}

var (
	sshFailed   = regexp.MustCompile(`^Failed (?:password|publickey|keyboard-interactive/pam) for (?:invalid user )?(\S+) from (\S+) port ([0-9]+)`)
	sshAccepted = regexp.MustCompile(`^Accepted (?:password|publickey|keyboard-interactive/pam) for (\S+) from (\S+) port ([0-9]+)`)
	sshInvalid  = regexp.MustCompile(`^Invalid user (\S+) from (\S+)(?: port ([0-9]+))?`)
	sudoCommand = regexp.MustCompile(`^\s*(\S+) : .*?USER=(\S+) ; COMMAND=(.*)$`)
	sudoFailure = regexp.MustCompile(`authentication failure;.*\buser=(\S+)`)
)

// adaptSyslog maps the messages GHOST knows (SSH authentication, sudo) and
// keeps any other line as a generic system event.
func adaptSyslog(raw []byte, c Context) ([]byte, bool) {
	m, ok := parseSyslog(string(raw), c.Now)
	if !ok {
		return nil, false
	}
	host := m.host
	if host == "" {
		host = c.Sender
	}
	e := v1{Time: stamp(m.time), Host: host, Process: field(m.app), Message: message(m.msg),
		Attrs: map[string]string{"severity": strconv.Itoa(m.severity), "facility": strconv.Itoa(m.facility)}}
	if c.Sensor != "" {
		e.Attrs["sensor"] = c.Sensor // bound to the authenticated sensor
	}
	app := strings.ToLower(m.app)
	switch {
	case app == "sshd" && sshFailed.MatchString(m.msg):
		s := sshFailed.FindStringSubmatch(m.msg)
		p, _ := strconv.Atoi(s[3])
		e.Kind, e.Action, e.Outcome, e.User, e.SrcIP, e.SrcPort = "auth", "login", "failure", field(s[1]), s[2], port(p)
	case app == "sshd" && sshAccepted.MatchString(m.msg):
		s := sshAccepted.FindStringSubmatch(m.msg)
		p, _ := strconv.Atoi(s[3])
		e.Kind, e.Action, e.Outcome, e.User, e.SrcIP, e.SrcPort = "auth", "login", "success", field(s[1]), s[2], port(p)
	case app == "sshd" && sshInvalid.MatchString(m.msg):
		s := sshInvalid.FindStringSubmatch(m.msg)
		e.Kind, e.Action, e.Outcome, e.User, e.SrcIP = "auth", "login", "failure", field(s[1]), s[2]
		e.Attrs["reason"] = "invalid_user"
	case app == "sudo" && sudoCommand.MatchString(m.msg):
		s := sudoCommand.FindStringSubmatch(m.msg)
		e.Kind, e.Action, e.Outcome, e.User = "auth", "privilege.use", "success", field(s[1])
		e.Attrs["target_user"], e.Attrs["command"] = field(s[2]), field(s[3])
	case app == "sudo" && sudoFailure.MatchString(m.msg):
		s := sudoFailure.FindStringSubmatch(m.msg)
		e.Kind, e.Action, e.Outcome, e.User = "auth", "privilege.use", "failure", field(s[1])
	case app == "ghost-av" && (strings.HasPrefix(m.msg, "malware.detected ") || strings.HasPrefix(m.msg, "fim.changed ")):
		// GHOST agent (E8): "<action> key=value ...".
		act, rest, _ := strings.Cut(m.msg, " ")
		e.Kind, e.Action = "file", act
		for k, v := range avFields(rest) {
			switch k {
			case "rule", "kind", "path", "sha256", "size", "what":
				e.Attrs[k] = field(v)
			case "id":
				// The agent's stable event identifier (A1): a resent line
				// is refused by the collector as a duplicate.
				if eventIDRE.MatchString(v) {
					e.ID = v
				}
			}
		}
	default:
		e.Kind, e.Action = "system", "syslog.message"
		if app != "" {
			e.Attrs["app"] = field(m.app)
		}
	}
	for k, v := range e.Attrs {
		if v == "" {
			delete(e.Attrs, k)
		}
	}
	return e.marshal()
}

// avFields reads key=value pairs (values may be quoted).
func avFields(s string) map[string]string {
	out := map[string]string{}
	for len(s) > 0 {
		s = strings.TrimLeft(s, " ")
		k, rest, ok := strings.Cut(s, "=")
		if !ok || k == "" {
			break
		}
		var v string
		if strings.HasPrefix(rest, "\"") {
			if u, err := strconv.QuotedPrefix(rest); err == nil {
				v, _ = strconv.Unquote(u)
				rest = rest[len(u):]
			} else {
				break
			}
		} else {
			v, rest, _ = strings.Cut(rest, " ")
		}
		out[k] = v
		s = rest
	}
	return out
}
