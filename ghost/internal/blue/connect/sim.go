// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package connect

import (
	"context"
	"fmt"
	"io"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
)

// SimConfig configures a simulated source: it produces realistic native
// records of a format (authentication failures and successes, connections,
// cloud logins) through the real adapter, without reaching any system. It
// serves tests and demonstrations.
type SimConfig struct {
	Source   string
	Format   Format
	Host     string // the monitored host the records are about (an asset of the mandate)
	Clock    monitor.Clock
	PerBatch int           // records per batch (default 10)
	Interval time.Duration // wait between batches (default 1 s)
	Total    int           // stop (io.EOF) after this many records; 0: never
	Sleep    Sleep
}

// Simulated is a deterministic generator.
type Simulated struct {
	cfg   SimConfig
	adapt Adapter
	n     int
	c     counters
}

// NewSimulated checks the configuration.
func NewSimulated(cfg SimConfig) (*Simulated, error) {
	a, ok := AdapterFor(cfg.Format)
	if !ok || cfg.Format == FormatV1 {
		return nil, fmt.Errorf("connect: no simulation for format %q", cfg.Format)
	}
	if cfg.Host == "" || cfg.Clock == nil {
		return nil, fmt.Errorf("connect: a simulated source needs a host and a clock")
	}
	if cfg.PerBatch <= 0 || cfg.PerBatch > MaxBatch {
		cfg.PerBatch = 10
	}
	if cfg.Interval == 0 {
		cfg.Interval = time.Second
	}
	if cfg.Sleep == nil {
		cfg.Sleep = realSleep
	}
	return &Simulated{cfg: cfg, adapt: a}, nil
}

func (s *Simulated) ID() string   { return s.cfg.Source }
func (s *Simulated) Stats() Stats { return s.c.snapshot() }

// Next returns the next batch of simulated records.
func (s *Simulated) Next(ctx context.Context) ([][]byte, error) {
	if s.cfg.Total > 0 && s.n >= s.cfg.Total {
		return nil, io.EOF
	}
	if s.n > 0 {
		if err := s.cfg.Sleep(ctx, s.cfg.Interval); err != nil {
			return nil, err
		}
	}
	now := s.cfg.Clock.Now().UTC()
	var batch [][]byte
	for i := 0; i < s.cfg.PerBatch && (s.cfg.Total == 0 || s.n < s.cfg.Total); i++ {
		raw := s.native(s.n, now)
		s.n++
		s.c.received.Add(1)
		out, ok := s.adapt([]byte(raw), Context{Now: now, Host: s.cfg.Host})
		if !ok {
			s.c.unread.Add(1)
			out = Convert(func([]byte, Context) ([]byte, bool) { return nil, false }, []byte(raw), Context{})
		}
		batch = append(batch, out)
	}
	return batch, nil
}

// native builds the i-th record: mostly ordinary activity, with a burst of
// authentication failures from one address every 50 records.
func (s *Simulated) native(i int, now time.Time) string {
	h, ts := s.cfg.Host, now.Format(time.RFC3339)
	src := fmt.Sprintf("198.51.100.%d", 10+i%20)
	user := []string{"alice", "bob", "carol", "dave"}[i%4]
	failure := i%50 >= 30 // 20 failures in a row from one address
	if failure {
		src, user = "203.0.113.66", fmt.Sprintf("user%d", i%7)
	}
	switch s.cfg.Format {
	case FormatSyslog:
		verb := "Accepted password"
		if failure {
			verb = "Failed password"
		}
		return fmt.Sprintf("<38>1 %s %s sshd 1234 - - %s for %s from %s port %d ssh2", ts, h, verb, user, src, 40000+i)
	case FormatWindows:
		id := 4624
		if failure {
			id = 4625
		}
		return fmt.Sprintf(`{"@timestamp":%q,"winlog":{"event_id":%d,"computer_name":%q,"event_data":{"TargetUserName":%q,"IpAddress":%q,"IpPort":"%d"}}}`,
			ts, id, h, user, src, 40000+i)
	case FormatCloudTrail:
		result := "Success"
		if failure {
			result = "Failure"
		}
		return fmt.Sprintf(`{"eventTime":%q,"eventName":"ConsoleLogin","eventSource":"signin.amazonaws.com","sourceIPAddress":%q,"recipientAccountId":%q,"eventID":"sim-%d","userIdentity":{"type":"IAMUser","userName":%q},"responseElements":{"ConsoleLogin":%q}}`,
			now.Format(time.RFC3339), src, h, i, user, result)
	case FormatCloudAudit:
		result := "success"
		if failure {
			result = "failure"
		}
		return fmt.Sprintf(`{"id":"sim-%d","time":%q,"tenant":%q,"actor":%q,"action":"sign-in","resource":"portal","result":%q,"src_ip":%q}`,
			i, ts, h, user, result, src)
	case FormatZeek:
		state := "SF"
		if failure {
			state = "REJ"
		}
		return fmt.Sprintf(`{"ts":%d.5,"uid":"Csim%d","id.orig_h":%q,"id.orig_p":%d,"id.resp_h":"192.0.2.10","id.resp_p":%d,"proto":"tcp","conn_state":%q}`,
			now.Unix(), i, src, 40000+i, 20+i%40, state)
	case FormatWebAccess:
		req, status := "GET /produits/chaussures HTTP/1.1", 200
		if failure {
			req, status = "GET /../../etc/passwd HTTP/1.1", 404
		}
		return fmt.Sprintf(`%s - - [%s] "%s" %d 512 "-" "Mozilla/5.0"`, src, now.Format("02/Jan/2006:15:04:05 -0700"), req, status)
	default: // FormatEDR
		action, outcome := "process.start", "success"
		if failure {
			action, outcome = "login", "failure"
		}
		cat := "process"
		if failure {
			cat = "auth"
		}
		return fmt.Sprintf(`{"id":"sim-%d","timestamp":%q,"hostname":%q,"category":%q,"action":%q,"outcome":%q,"user":%q,"process":"/usr/bin/app","src_ip":%q}`,
			i, ts, h, cat, action, outcome, user, src)
	}
}
