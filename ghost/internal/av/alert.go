// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package av

import (
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"
)

// Alerts go to the Blue Team's syslog input (GHOST_BLUE_SYSLOG_*), as RFC
// 5424 messages of the "ghost-av" application, which Blue maps to file
// events and detects (rules agent.malware.detected, agent.fim.changed).

// Syslog writes RFC 5424 lines to a TCP (octet-counted) or UDP target.
type Syslog struct {
	Network, Addr string // "tcp" or "udp", host:port
	Host          string
	Dial          func(network, addr string) (net.Conn, error)
}

func kv(v string) string {
	v = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return '?'
		}
		return r
	}, v)
	if strings.ContainsAny(v, " \"=") {
		return fmt.Sprintf("%q", v)
	}
	return v
}

// Line formats one message (priority: facility local0, severity given).
func (s Syslog) Line(sev int, msg string, at time.Time) string {
	host := s.Host
	if host == "" {
		host, _ = os.Hostname()
	}
	return fmt.Sprintf("<%d>1 %s %s ghost-av - - - %s", 16*8+sev, at.UTC().Format(time.RFC3339), host, msg)
}

// Send sends lines.
func (s Syslog) Send(lines []string) error {
	dial := s.Dial
	if dial == nil {
		dial = func(n, a string) (net.Conn, error) { return net.DialTimeout(n, a, 5*time.Second) }
	}
	c, err := dial(s.Network, s.Addr)
	if err != nil {
		return err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	for _, l := range lines {
		var w string
		if s.Network == "tcp" {
			w = fmt.Sprintf("%d %s", len(l), l)
		} else {
			w = l
		}
		if _, err := io.WriteString(c, w); err != nil {
			return err
		}
	}
	return nil
}

// DetectionLine is the message of a detection.
func DetectionLine(d Detection) string {
	return fmt.Sprintf("malware.detected rule=%s kind=%s path=%s sha256=%s size=%d", kv(d.Name), d.Kind, kv(d.Path), d.SHA256, d.Size)
}

// ChangeLine is the message of an integrity change.
func ChangeLine(c Change) string {
	return fmt.Sprintf("fim.changed what=%s path=%s", c.What, kv(c.Path))
}
