// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package homedns is the home mode's DNS filter (docs/ghost/MAISON.md): the
// box hands GHOST's address to the devices of the home as their DNS server;
// GHOST answers "does not exist" for the domains of the blocking lists
// (malware, phishing) and forwards every other question to the upstream
// resolver.
//
// Privacy first: the names a device looks up are never written down, only
// the blocked ones (what the owner must be told about) and, per device
// address, when it was last seen (to notice a new device). Only questions
// from home network addresses are answered: GHOST is not an open resolver.
package homedns

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// List is a set of blocked domains; a domain blocks its subdomains.
type List struct {
	names map[string]string // domain -> list name
}

// Size is the number of blocked domains.
func (l *List) Size() int {
	if l == nil {
		return 0
	}
	return len(l.names)
}

// Blocked returns the list that blocks name, if any.
func (l *List) Blocked(name string) (string, bool) {
	if l == nil {
		return "", false
	}
	n := strings.TrimSuffix(strings.ToLower(name), ".")
	for n != "" {
		if src, ok := l.names[n]; ok {
			return src, true
		}
		i := strings.IndexByte(n, '.')
		if i < 0 {
			break
		}
		n = n[i+1:]
	}
	return "", false
}

// ParseList reads a blocking list: a hosts file ("0.0.0.0 domain" or
// "127.0.0.1 domain") or one domain per line; "#" starts a comment.
func ParseList(r io.Reader, src string, into *List) {
	if into.names == nil {
		into.names = map[string]string{}
	}
	sc := bufio.NewScanner(io.LimitReader(r, 64<<20))
	sc.Buffer(make([]byte, 64<<10), 64<<10)
	for sc.Scan() {
		l := sc.Text()
		if i := strings.IndexByte(l, '#'); i >= 0 {
			l = l[:i]
		}
		f := strings.Fields(l)
		if len(f) == 0 {
			continue
		}
		d := f[0]
		if len(f) >= 2 && net.ParseIP(f[0]) != nil {
			d = f[1]
		}
		d = strings.TrimSuffix(strings.ToLower(d), ".")
		if validName(d) && d != "localhost" {
			into.names[d] = src
		}
	}
}

func validName(d string) bool {
	if len(d) < 3 || len(d) > 253 || !strings.Contains(d, ".") {
		return false
	}
	for _, c := range d {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '.' || c == '_') {
			return false
		}
	}
	return true
}

// LoadDir reads every *.txt and *.hosts list of dir (the list name is the
// file name).
func LoadDir(dir string) (*List, error) {
	l := &List{names: map[string]string{}}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return l, err
	}
	for _, e := range ents {
		n := e.Name()
		if !e.Type().IsRegular() || !(strings.HasSuffix(n, ".txt") || strings.HasSuffix(n, ".hosts")) {
			continue
		}
		f, err := os.Open(filepath.Join(dir, n)) // #nosec G304 -- our own list directory
		if err != nil {
			continue
		}
		ParseList(f, strings.TrimSuffix(strings.TrimSuffix(n, ".txt"), ".hosts"), l)
		_ = f.Close()
	}
	return l, nil
}

// Blocked is one blocked lookup, written for the console.
type Blocked struct {
	At     time.Time `json:"at"`
	Client string    `json:"client"`
	Domain string    `json:"domain"`
	List   string    `json:"list"`
}

// Server answers DNS questions over UDP.
type Server struct {
	Upstream []string      // resolvers, "9.9.9.9:53"
	Dir      string        // where blocked.jsonl and clients.json go
	Lists    []string      // directories of the blocking lists
	Timeout  time.Duration // upstream timeout
	Now      func() time.Time

	mu      sync.Mutex
	list    *List
	listMod time.Time
	clients map[string]time.Time
	act     map[string]*Activity
	rate    map[string]*bucket
	logf    *os.File
}

type bucket struct {
	tokens float64
	last   time.Time
}

const (
	ratePerSec = 50.0
	rateBurst  = 200.0
)

func (s *Server) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// Reload reads the lists again when one of them changed.
func (s *Server) Reload() {
	var newest time.Time
	for _, d := range s.Lists {
		ents, _ := os.ReadDir(d)
		for _, e := range ents {
			if info, err := e.Info(); err == nil && info.ModTime().After(newest) {
				newest = info.ModTime()
			}
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.list != nil && !newest.After(s.listMod) {
		return
	}
	l := &List{names: map[string]string{}}
	for _, d := range s.Lists {
		if one, err := LoadDir(d); err == nil {
			for k, v := range one.names {
				l.names[k] = v
			}
		}
	}
	s.list, s.listMod = l, newest
}

// allow applies a token bucket per client (the filter must not be usable
// to flood).
func (s *Server) allow(client string, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.rate == nil {
		s.rate = map[string]*bucket{}
	}
	b := s.rate[client]
	if b == nil {
		if len(s.rate) > 4096 {
			s.rate = map[string]*bucket{}
		}
		b = &bucket{tokens: rateBurst, last: now}
		s.rate[client] = b
	}
	b.tokens += now.Sub(b.last).Seconds() * ratePerSec
	if b.tokens > rateBurst {
		b.tokens = rateBurst
	}
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// homeAddr reports whether a question may be answered.
func homeAddr(a netip.Addr) bool {
	return a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast()
}

// Answer handles one question received over UDP and returns the reply
// (nil: no reply).
func (s *Server) Answer(ctx context.Context, q []byte, client netip.Addr) []byte {
	return s.answer(ctx, q, client, "udp")
}

func (s *Server) answer(ctx context.Context, q []byte, client netip.Addr, network string) []byte {
	now := s.now()
	client = client.Unmap()
	if !homeAddr(client) || !s.allow(client.String(), now) {
		return nil
	}
	var p dnsmessage.Parser
	h, err := p.Start(q)
	if err != nil || h.Response {
		return nil
	}
	qs, err := p.AllQuestions()
	if err != nil || len(qs) != 1 {
		return reply(h, nil, dnsmessage.RCodeFormatError)
	}
	s.seen(client.String(), now)
	name := qs[0].Name.String()
	s.mu.Lock()
	list := s.list
	s.mu.Unlock()
	if src, ok := list.Blocked(name); ok {
		s.countBlocked(client.String())
		s.record(Blocked{At: now.UTC(), Client: client.String(), Domain: strings.TrimSuffix(strings.ToLower(name), "."), List: src})
		return reply(h, qs, dnsmessage.RCodeNameError)
	}
	if out := s.forward(ctx, q, network); out != nil {
		return out
	}
	return reply(h, qs, dnsmessage.RCodeServerFailure)
}

// reply builds an answer without records with the given code.
func reply(h dnsmessage.Header, qs []dnsmessage.Question, code dnsmessage.RCode) []byte {
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: h.ID, Response: true, RecursionDesired: h.RecursionDesired, RecursionAvailable: true, RCode: code})
	b.EnableCompression()
	_ = b.StartQuestions()
	for _, q := range qs {
		_ = b.Question(q)
	}
	out, err := b.Finish()
	if err != nil {
		return nil
	}
	return out
}

// forward sends the question unchanged to the first upstream that answers,
// over the same transport as the client (a client that retries over TCP
// after a truncated answer gets the full one), and returns the answer if it
// matches the question's ID.
func (s *Server) forward(ctx context.Context, q []byte, network string) []byte {
	to := s.Timeout
	if to <= 0 {
		to = 3 * time.Second
	}
	var refused []byte
	for _, up := range s.Upstream {
		c, err := (&net.Dialer{Timeout: to}).DialContext(ctx, network, up)
		if err != nil {
			continue
		}
		_ = c.SetDeadline(time.Now().Add(to))
		var out []byte
		if network == "tcp" {
			if writeTCP(c, q) == nil {
				out, _ = readTCP(c)
			}
		} else if _, err := c.Write(q); err == nil {
			buf := make([]byte, 4096)
			if n, err := c.Read(buf); err == nil {
				out = buf[:n]
			}
		}
		_ = c.Close()
		if len(out) < 12 || out[0] != q[0] || out[1] != q[1] {
			continue
		}
		// Some networks (mobile carriers) refuse public resolvers: a
		// REFUSED answer only counts if no other resolver does better.
		if out[3]&0x0f == 5 {
			refused = out
			continue
		}
		return out
	}
	return refused
}

// readTCP reads one length-prefixed DNS message (RFC 1035 4.2.2).
func readTCP(c io.Reader) ([]byte, error) {
	var l [2]byte
	if _, err := io.ReadFull(c, l[:]); err != nil {
		return nil, err
	}
	n := int(l[0])<<8 | int(l[1])
	if n < 12 {
		return nil, errors.New("homedns: short message")
	}
	b := make([]byte, n)
	_, err := io.ReadFull(c, b)
	return b, err
}

func writeTCP(c io.Writer, m []byte) error {
	if len(m) > 0xffff {
		return errors.New("homedns: message too long")
	}
	out := binary.BigEndian.AppendUint16(make([]byte, 0, 2+len(m)), uint16(len(m))) // #nosec G115 -- checked above
	_, err := c.Write(append(out, m...))
	return err
}

// Activity counts one device's lookups of the current day: numbers only,
// never the names it looked up.
type Activity struct {
	Day     string `json:"day"`
	Queries int    `json:"queries"`
	Blocked int    `json:"blocked"`
}

func (s *Server) seen(client string, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.clients == nil {
		s.clients, s.act = map[string]time.Time{}, map[string]*Activity{}
	}
	if len(s.clients) < 4096 {
		s.clients[client] = now.UTC()
		day := now.UTC().Format("2006-01-02")
		a := s.act[client]
		if a == nil || a.Day != day {
			a = &Activity{Day: day}
			s.act[client] = a
		}
		a.Queries++
	}
}

func (s *Server) countBlocked(client string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if a := s.act[client]; a != nil {
		a.Blocked++
	}
}

func (s *Server) record(b Blocked) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.logf == nil {
		f, err := os.OpenFile(filepath.Join(s.Dir, "bloques.jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600) // #nosec G304 -- our own directory
		if err != nil {
			return
		}
		s.logf = f
	}
	raw, _ := json.Marshal(b)
	_, _ = s.logf.Write(append(raw, '\n'))
}

// Flush writes the devices seen (clients.json) and trims the blocked log
// when it grows past 8 MB (the console has read it by then).
func (s *Server) Flush() error {
	s.mu.Lock()
	b, _ := json.MarshalIndent(map[string]any{"clients": s.clients, "activity": s.act, "domains": s.list.Size(), "at": s.now().UTC()}, "", " ")
	if s.logf != nil {
		if st, err := s.logf.Stat(); err == nil && st.Size() > 8<<20 {
			_ = s.logf.Close()
			s.logf = nil
			_ = os.Rename(filepath.Join(s.Dir, "bloques.jsonl"), filepath.Join(s.Dir, "bloques.1.jsonl"))
		}
	}
	s.mu.Unlock()
	tmp := filepath.Join(s.Dir, ".clients.part")
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(s.Dir, "clients.json"))
}

// Serve answers on pc until ctx ends.
func (s *Server) Serve(ctx context.Context, pc net.PacketConn) error {
	if s.Dir == "" {
		return errors.New("homedns: Dir is required")
	}
	s.Reload()
	go func() {
		t := time.NewTicker(time.Minute)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				_ = pc.Close()
				return
			case <-t.C:
				s.Reload()
				_ = s.Flush()
			}
		}
	}()
	sem := make(chan struct{}, 256)
	buf := make([]byte, 1500)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		ua, ok := from.(*net.UDPAddr)
		if !ok {
			continue
		}
		addr, _ := netip.AddrFromSlice(ua.IP)
		q := append([]byte(nil), buf[:n]...)
		select {
		case sem <- struct{}{}:
		default:
			continue // overloaded: drop rather than queue
		}
		go func() {
			defer func() { <-sem }()
			if out := s.Answer(ctx, q, addr); out != nil {
				_, _ = pc.WriteTo(out, from)
			}
		}()
	}
}

// ServeTCP answers over TCP on ln until ctx ends: at most 64 connections at
// a time, 10 seconds and 16 questions per connection.
func (s *Server) ServeTCP(ctx context.Context, ln net.Listener) error {
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	sem := make(chan struct{}, 64)
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		ta, ok := c.RemoteAddr().(*net.TCPAddr)
		if !ok {
			_ = c.Close()
			continue
		}
		addr, _ := netip.AddrFromSlice(ta.IP)
		if !homeAddr(addr.Unmap()) {
			_ = c.Close()
			continue
		}
		select {
		case sem <- struct{}{}:
		default:
			_ = c.Close()
			continue
		}
		go func() {
			defer func() { <-sem }()
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(10 * time.Second))
			for i := 0; i < 16; i++ {
				q, err := readTCP(c)
				if err != nil {
					return
				}
				out := s.answer(ctx, q, addr, "tcp")
				if out == nil || writeTCP(c, out) != nil {
					return
				}
			}
		}()
	}
}
