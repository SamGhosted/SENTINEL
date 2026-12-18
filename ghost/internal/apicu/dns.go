// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package apicu

import (
	"context"
	"encoding/binary"
	"errors"
	"math"
	"net"
	"strings"
	"sync"
	"time"
)

// DNS filter of the gateway (E6): queries for malicious domains are
// refused, and DNS tunnels (data hidden in long, random names, or a flood
// of distinct names under one domain) are detected and refused. Clients of
// the zones use the gateway's resolver; a gateway rule refuses DNS to
// anything else.

// DNSDecision is the filter's verdict.
type DNSDecision struct {
	Allow  bool
	Rule   string // blocklist, tunnel-label, tunnel-entropy, tunnel-volume
	Reason string // French
}

// DNSFilter decides on queries.
type DNSFilter struct {
	Blocked map[string]bool // domains (and their subdomains)
	// Tunnel thresholds (defaults: label 52 characters, 3.8 bits per
	// character on labels of 24+, 120 distinct names per domain in 10 min).
	MaxLabel    int
	MaxEntropy  float64
	MaxDistinct int
	Window      time.Duration
	Now         func() time.Time
	mu          sync.Mutex
	seen        map[string]map[string]time.Time // registered domain -> names
}

// ParseBlocklist reads a domain list (one per line, "#" comments, hosts
// format "0.0.0.0 domain" accepted).
func ParseBlocklist(s string) map[string]bool {
	out := map[string]bool{}
	for _, ln := range strings.Split(s, "\n") {
		ln = strings.TrimSpace(strings.SplitN(ln, "#", 2)[0])
		f := strings.Fields(ln)
		if len(f) == 0 {
			continue
		}
		d := f[len(f)-1]
		d = strings.TrimSuffix(strings.ToLower(d), ".")
		if strings.Count(d, ".") >= 1 && !strings.ContainsAny(d, "/:") {
			out[d] = true
		}
	}
	return out
}

func labelEntropy(s string) float64 {
	n := map[rune]float64{}
	for _, c := range s {
		n[c]++
	}
	var h float64
	l := float64(len(s))
	for _, c := range n {
		p := c / l
		h -= p * math.Log2(p)
	}
	return h
}

// registered returns the last two labels (a simple approximation of the
// registered domain; three for the usual second-level suffixes).
func registered(name string) string {
	ls := strings.Split(name, ".")
	if len(ls) <= 2 {
		return name
	}
	n := 2
	if sl := ls[len(ls)-2]; len(sl) <= 3 && (sl == "co" || sl == "com" || sl == "gouv" || sl == "org" || sl == "ac" || sl == "net") {
		n = 3
	}
	if n > len(ls) {
		n = len(ls)
	}
	return strings.Join(ls[len(ls)-n:], ".")
}

// Decide decides on one query name.
func (f *DNSFilter) Decide(name string) DNSDecision {
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	for d := name; d != ""; {
		if f.Blocked[d] {
			return DNSDecision{Rule: "blocklist", Reason: "domaine malveillant connu (" + d + ")"}
		}
		i := strings.IndexByte(d, '.')
		if i < 0 {
			break
		}
		d = d[i+1:]
	}
	maxLabel, maxEnt, maxDistinct, win := f.MaxLabel, f.MaxEntropy, f.MaxDistinct, f.Window
	if maxLabel == 0 {
		maxLabel = 52
	}
	if maxEnt == 0 {
		maxEnt = 3.8
	}
	if maxDistinct == 0 {
		maxDistinct = 120
	}
	if win == 0 {
		win = 10 * time.Minute
	}
	reg := registered(name)
	sub := strings.TrimSuffix(strings.TrimSuffix(name, reg), ".")
	for _, l := range strings.Split(sub, ".") {
		if len(l) > maxLabel {
			return DNSDecision{Rule: "tunnel-label", Reason: "nom anormalement long sous " + reg + " (tunnel DNS probable)"}
		}
		if len(l) >= 24 && labelEntropy(l) > maxEnt {
			return DNSDecision{Rule: "tunnel-entropy", Reason: "nom aléatoire sous " + reg + " (données encodées, tunnel DNS probable)"}
		}
	}
	if sub != "" {
		now := time.Now()
		if f.Now != nil {
			now = f.Now()
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.seen == nil {
			f.seen = map[string]map[string]time.Time{}
		}
		m := f.seen[reg]
		if m == nil {
			m = map[string]time.Time{}
			f.seen[reg] = m
		}
		m[name] = now
		for k, t := range m {
			if now.Sub(t) > win {
				delete(m, k)
			}
		}
		if len(m) > maxDistinct {
			return DNSDecision{Rule: "tunnel-volume", Reason: "trop de noms différents sous " + reg + " en peu de temps (tunnel DNS probable)"}
		}
	}
	return DNSDecision{Allow: true}
}

// QueryName reads the first question name of a DNS message.
func QueryName(msg []byte) (string, error) {
	if len(msg) < 12 || binary.BigEndian.Uint16(msg[4:6]) == 0 {
		return "", errors.New("apicu: not a DNS query")
	}
	var labels []string
	i := 12
	for n := 0; ; n++ {
		if i >= len(msg) || n > 127 {
			return "", errors.New("apicu: truncated DNS name")
		}
		l := int(msg[i])
		if l == 0 {
			break
		}
		if l&0xC0 != 0 || i+1+l > len(msg) {
			return "", errors.New("apicu: unexpected DNS name encoding")
		}
		labels = append(labels, string(msg[i+1:i+1+l]))
		i += 1 + l
	}
	name := strings.Join(labels, ".")
	if len(name) > 253 {
		return "", errors.New("apicu: DNS name too long")
	}
	return name, nil
}

// refused builds a REFUSED answer to a query.
func refused(q []byte) []byte {
	r := append([]byte(nil), q...)
	r[2] |= 0x80             // QR
	r[3] = (r[3] & 0xF0) | 5 // RCODE REFUSED
	binary.BigEndian.PutUint16(r[6:8], 0)
	binary.BigEndian.PutUint16(r[8:10], 0)
	binary.BigEndian.PutUint16(r[10:12], 0)
	return r
}

// DNSProxy answers the zones' queries: refused ones get REFUSED, others
// are forwarded to the upstream resolver.
type DNSProxy struct {
	Filter   *DNSFilter
	Upstream string // host:port
	Sink     Sink
	Timeout  time.Duration
}

// Serve reads queries on conn until ctx ends.
func (p *DNSProxy) Serve(ctx context.Context, conn net.PacketConn) error {
	go func() { <-ctx.Done(); _ = conn.Close() }()
	buf := make([]byte, 4096)
	for {
		n, addr, err := conn.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		q := append([]byte(nil), buf[:n]...)
		go p.handle(conn, addr, q)
	}
}

func (p *DNSProxy) handle(conn net.PacketConn, addr net.Addr, q []byte) {
	name, err := QueryName(q)
	if err != nil {
		return
	}
	if d := p.Filter.Decide(name); !d.Allow {
		if p.Sink != nil {
			p.Sink.Emit(Event{Time: time.Now().UTC(), Client: addr.String(), Host: name, Layer: "dns", Rule: d.Rule, Reason: d.Reason, Action: "blocked"})
		}
		_, _ = conn.WriteTo(refused(q), addr)
		return
	}
	t := p.Timeout
	if t == 0 {
		t = 3 * time.Second
	}
	up, err := net.DialTimeout("udp", p.Upstream, t)
	if err != nil {
		return
	}
	defer up.Close()
	_ = up.SetDeadline(time.Now().Add(t))
	if _, err := up.Write(q); err != nil {
		return
	}
	buf := make([]byte, 4096)
	n, err := up.Read(buf)
	if err != nil || n < 12 || buf[0] != q[0] || buf[1] != q[1] {
		return
	}
	_, _ = conn.WriteTo(buf[:n], addr)
}
