// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package capacity

import (
	"context"
	"errors"
	"fmt"
	"net"
	"regexp"
	"time"
)

// SyslogTrigger sends one benign RFC 5424 line carrying the marker to a
// syslog relay of the client (the one that forwards to GHOST), so the probe
// crosses the relay, the connector, the collector and the rules.
type SyslogTrigger struct {
	Network string // "udp" or "tcp"
	Addr    string // relay host:port
	Host    string // HOSTNAME field: a monitored asset of the source's mandate
	App     string // APP-NAME (default "ghost-capacity")
	Clock   func() time.Time
}

var syslogField = regexp.MustCompile(`^[!-~]{1,255}$`)

// Check validates the trigger configuration.
func (s SyslogTrigger) Check() error {
	if s.Network != "udp" && s.Network != "tcp" {
		return errors.New("capacity: syslog trigger: network must be udp or tcp")
	}
	if _, _, err := net.SplitHostPort(s.Addr); err != nil {
		return fmt.Errorf("capacity: syslog trigger: address: %w", err)
	}
	if !syslogField.MatchString(s.Host) || (s.App != "" && !syslogField.MatchString(s.App)) {
		return errors.New("capacity: syslog trigger: invalid host or application name")
	}
	return nil
}

// Line renders the record sent for marker.
func (s SyslogTrigger) Line(marker string) string {
	app := s.App
	if app == "" {
		app = "ghost-capacity"
	}
	now := time.Now
	if s.Clock != nil {
		now = s.Clock
	}
	// Facility user (1), severity notice (5): <13>.
	return fmt.Sprintf("<13>1 %s %s %s - - - GHOST capacity probe %s\n",
		now().UTC().Format(time.RFC3339), s.Host, app, marker)
}

// Fire implements Trigger.
func (s SyslogTrigger) Fire(ctx context.Context, marker string) error {
	if err := s.Check(); err != nil {
		return err
	}
	d := net.Dialer{Timeout: 10 * time.Second}
	c, err := d.DialContext(ctx, s.Network, s.Addr)
	if err != nil {
		return fmt.Errorf("syslog relay unreachable: %w", err)
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	_, err = c.Write([]byte(s.Line(marker)))
	return err
}
