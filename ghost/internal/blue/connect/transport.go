// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package connect

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
)

// Bounds of the transports.
const (
	MaxBatch        = 1000    // records per batch handed to the collector
	MaxBatchBytes   = 1 << 20 // bytes per batch
	DefaultQueueLen = 10_000  // records waiting between a listener and the collector
	// MaxQueueBytes bounds the bytes waiting in one queue, whatever the
	// record count: a flood of large records (a UDP sender's address can
	// be forged) is dropped and counted, never held in memory.
	MaxQueueBytes = 32 << 20
	MaxConns      = 64 // TCP connections at once
	idleTimeout   = 5 * time.Minute
)

// Stats are a connector's counters.
type Stats struct {
	Received      uint64 `json:"received"`       // native records received
	Unread        uint64 `json:"unread"`         // records the adapter could not read (sent on, refused by the collector)
	DroppedFull   uint64 `json:"dropped_full"`   // records dropped: queue full
	RefusedSender uint64 `json:"refused_sender"` // datagrams or connections from a sender not allowed
	TooLong       uint64 `json:"too_long"`       // records above the size bound
	// Flow listener (E4): data sets refused for an unknown template, and
	// exporter template states forgotten to make room.
	FlowNoTemplate     uint64 `json:"flow_no_template,omitempty"`
	FlowDomainsEvicted uint64 `json:"flow_domains_evicted,omitempty"`
}

type counters struct {
	received, unread, droppedFull, refusedSender, tooLong atomic.Uint64
}

func (c *counters) snapshot() Stats {
	return Stats{Received: c.received.Load(), Unread: c.unread.Load(), DroppedFull: c.droppedFull.Load(),
		RefusedSender: c.refusedSender.Load(), TooLong: c.tooLong.Load()}
}

// queue is the bounded buffer between a receiving goroutine and Next.
type queue struct {
	ch    chan []byte
	c     *counters
	bytes atomic.Int64 // bytes waiting in ch
}

func newQueue(n int, c *counters) *queue {
	if n <= 0 {
		n = DefaultQueueLen
	}
	return &queue{ch: make(chan []byte, n), c: c}
}

// put never blocks: a full queue drops and counts (a flood must not stall
// the receivers; the loss is visible).
func (q *queue) put(rec []byte) {
	n := int64(len(rec))
	if q.bytes.Add(n) > MaxQueueBytes {
		q.bytes.Add(-n)
		q.c.droppedFull.Add(1)
		return
	}
	select {
	case q.ch <- rec:
	default:
		q.bytes.Add(-n)
		q.c.droppedFull.Add(1)
	}
}

// next waits for at least one record, then drains up to the batch bounds.
func (q *queue) next(ctx context.Context) ([][]byte, error) {
	var batch [][]byte
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case r := <-q.ch:
		batch = append(batch, r)
	}
	size := len(batch[0])
	defer func() { q.bytes.Add(-int64(size)) }()
	for len(batch) < MaxBatch && size < MaxBatchBytes {
		select {
		case r := <-q.ch:
			batch = append(batch, r)
			size += len(r)
		default:
			return batch, nil
		}
	}
	return batch, nil
}

// ListenerConfig configures a listening connector.
type ListenerConfig struct {
	Source  string         // declared source ID
	Network string         // "udp" or "tcp" (syslog only)
	Addr    string         // host:port to listen on
	Allow   []netip.Prefix // senders allowed; required
	Format  Format         // FormatSyslog, FormatNetFlow5 (NetFlow v5, v9 and IPFIX) or FormatSFlow
	Host    string         // for flows: the exporter's asset identifier (default: its address)
	Clock   monitor.Clock
	Queue   int
	// TLS and Sensors configure the "tls" network (syslog over mutual TLS):
	// both are required there, ignored otherwise.
	TLS     *tls.Config
	Sensors []string
}

// FormatNetFlow5 is the binary flow export format (UDP listener only). The
// name is kept from D2; since E4 the listener also decodes NetFlow v9 and
// IPFIX, recognized by the version of each datagram.
const FormatNetFlow5 Format = "netflow5"

// Listener receives syslog lines (UDP or TCP) or NetFlow v5 datagrams
// (UDP) from allowed senders. It is a monitor.Source.
type Listener struct {
	cfg   ListenerConfig
	adapt Adapter
	q     *queue
	c     counters
	conns chan struct{}
	pc    net.PacketConn
	ln    net.Listener
	wg    sync.WaitGroup
	once  sync.Once
	done  chan struct{} // closed by Close

	sensors map[string]bool // over TLS: the declared sensor identities
	flows   *FlowDecoder    // flow listener: template state (v9, IPFIX)
}

// Listen binds the socket and starts receiving.
func Listen(cfg ListenerConfig) (*Listener, error) {
	if len(cfg.Allow) == 0 {
		return nil, errors.New("connect: a listener needs the addresses of the allowed senders")
	}
	if cfg.Clock == nil {
		return nil, errors.New("connect: a clock is required")
	}
	l := &Listener{cfg: cfg, conns: make(chan struct{}, MaxConns), done: make(chan struct{})}
	l.q = newQueue(cfg.Queue, &l.c)
	switch {
	case cfg.Format == FormatSyslog:
		l.adapt = adaptSyslog
	case cfg.Format == FormatNetFlow5 && cfg.Network == "udp":
		l.flows = NewFlowDecoder()
	case cfg.Format == FormatSFlow && cfg.Network == "udp":
	default:
		return nil, fmt.Errorf("connect: format %q cannot be received on %s", cfg.Format, cfg.Network)
	}
	var err error
	switch cfg.Network {
	case "udp":
		if l.pc, err = net.ListenPacket("udp", cfg.Addr); err != nil {
			return nil, err
		}
		l.wg.Add(1)
		go l.serveUDP()
	case "tcp":
		if l.ln, err = net.Listen("tcp", cfg.Addr); err != nil {
			return nil, err
		}
		l.wg.Add(1)
		go l.serveTCP()
	case "tls":
		if cfg.Format != FormatSyslog || cfg.TLS == nil || cfg.TLS.ClientAuth != tls.RequireAndVerifyClientCert || len(cfg.Sensors) == 0 {
			return nil, errors.New("connect: syslog over TLS needs a server certificate, a client CA and the declared sensors")
		}
		l.sensors = map[string]bool{}
		for _, s := range cfg.Sensors {
			if !sensorRE.MatchString(s) {
				return nil, fmt.Errorf("connect: invalid sensor identity %q", s)
			}
			l.sensors[s] = true
		}
		tc := cfg.TLS.Clone()
		if tc.MinVersion < tls.VersionTLS12 {
			tc.MinVersion = tls.VersionTLS12
		}
		ln, err := net.Listen("tcp", cfg.Addr)
		if err != nil {
			return nil, err
		}
		l.ln = tls.NewListener(ln, tc)
		l.wg.Add(1)
		go l.serveTCP()
	default:
		return nil, fmt.Errorf("connect: unknown network %q", cfg.Network)
	}
	return l, nil
}

// Addr is the address actually bound (useful with port 0).
func (l *Listener) Addr() string {
	if l.pc != nil {
		return l.pc.LocalAddr().String()
	}
	return l.ln.Addr().String()
}

// ID implements monitor.Source.
func (l *Listener) ID() string { return l.cfg.Source }

// Next implements monitor.Source.
func (l *Listener) Next(ctx context.Context) ([][]byte, error) { return l.q.next(ctx) }

// Stats returns the counters.
func (l *Listener) Stats() Stats {
	st := l.c.snapshot()
	if l.flows != nil {
		st.FlowNoTemplate, st.FlowDomainsEvicted = l.flows.Counts()
	}
	return st
}

// Close stops receiving and waits for the goroutines.
func (l *Listener) Close() error {
	var err error
	l.once.Do(func() {
		close(l.done)
		if l.pc != nil {
			err = l.pc.Close()
		}
		if l.ln != nil {
			err = l.ln.Close()
		}
		l.wg.Wait()
	})
	return err
}

func (l *Listener) allowed(a netip.Addr) bool {
	a = a.Unmap()
	for _, p := range l.cfg.Allow {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func (l *Listener) serveUDP() {
	defer l.wg.Done()
	buf := make([]byte, 65535)
	for {
		n, from, err := l.pc.ReadFrom(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		ua, ok := from.(*net.UDPAddr)
		if !ok || !l.allowed(ua.AddrPort().Addr()) {
			l.c.refusedSender.Add(1)
			continue
		}
		sender := ua.AddrPort().Addr().Unmap().String()
		data := append([]byte(nil), buf[:n]...)
		ctx := Context{Now: l.cfg.Clock.Now().UTC(), Sender: sender, Host: l.cfg.Host}
		if l.cfg.Format == FormatNetFlow5 || l.cfg.Format == FormatSFlow {
			l.c.received.Add(1)
			var recs [][]byte
			if l.flows != nil {
				recs = l.flows.Decode(data, ctx)
			} else {
				recs = AdaptSFlow(data, ctx)
			}
			for _, r := range recs {
				l.q.put(r)
			}
			continue
		}
		for _, line := range splitLines(data) {
			l.handle(line, ctx)
		}
	}
}

func (l *Listener) handle(line []byte, ctx Context) {
	if len(line) == 0 {
		return
	}
	l.c.received.Add(1)
	if len(line) > MaxRecord {
		l.c.tooLong.Add(1)
	}
	out, ok := l.adapt(clip(line), ctx)
	if !ok {
		l.c.unread.Add(1)
		out = Convert(func([]byte, Context) ([]byte, bool) { return nil, false }, line, ctx)
	}
	l.q.put(out)
}

func clip(b []byte) []byte {
	if len(b) > MaxRecord {
		return b[:MaxRecord]
	}
	return b
}

func splitLines(b []byte) [][]byte {
	var out [][]byte
	start := 0
	for i, c := range b {
		if c == '\n' {
			out = append(out, trimCR(b[start:i]))
			start = i + 1
		}
	}
	if start < len(b) {
		out = append(out, trimCR(b[start:]))
	}
	return out
}

func trimCR(b []byte) []byte {
	if len(b) > 0 && b[len(b)-1] == '\r' {
		return b[:len(b)-1]
	}
	return b
}

func (l *Listener) serveTCP() {
	defer l.wg.Done()
	var conns sync.WaitGroup
	defer conns.Wait()
	for {
		c, err := l.ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		ta, ok := c.RemoteAddr().(*net.TCPAddr)
		if !ok || !l.allowed(ta.AddrPort().Addr()) {
			l.c.refusedSender.Add(1)
			_ = c.Close()
			continue
		}
		select {
		case l.conns <- struct{}{}:
		default: // too many connections at once
			l.c.refusedSender.Add(1)
			_ = c.Close()
			continue
		}
		conns.Add(1)
		go func() {
			defer conns.Done()
			defer func() { <-l.conns }()
			sensor := ""
			if tc, ok := c.(*tls.Conn); ok {
				// Over TLS: the handshake verifies the certificate; the
				// identity must also be a declared sensor.
				_ = tc.SetDeadline(time.Now().Add(tlsHandshakeTimeout))
				id, ok := "", tc.Handshake() == nil
				if ok {
					id, ok = sensorOf(tc.ConnectionState())
				}
				if !ok || !l.sensors[id] {
					l.c.refusedSender.Add(1)
					_ = c.Close()
					return
				}
				_ = tc.SetDeadline(time.Time{})
				sensor = id
			}
			l.serveConn(c, ta.AddrPort().Addr().Unmap().String(), sensor)
		}()
	}
}

// serveConn reads RFC 6587 framing: octet counting ("LEN SP MSG") when a
// frame starts with a digit, otherwise one line per message.
func (l *Listener) serveConn(c net.Conn, sender, sensor string) {
	defer func() { _ = c.Close() }()
	stop := make(chan struct{})
	defer close(stop)
	go func() { // close the connection when the listener closes
		select {
		case <-stop:
		case <-l.done:
			_ = c.Close()
		}
	}()
	r := bufio.NewReaderSize(c, 64<<10)
	for {
		_ = c.SetReadDeadline(time.Now().Add(idleTimeout))
		b, err := r.Peek(1)
		if err != nil {
			return
		}
		var msg []byte
		if b[0] >= '0' && b[0] <= '9' {
			lenStr, err := r.ReadString(' ')
			if err != nil || len(lenStr) > 8 {
				return
			}
			n, err := strconv.Atoi(lenStr[:len(lenStr)-1])
			if err != nil || n < 1 || n > MaxRecord {
				l.c.tooLong.Add(1)
				return // framing lost: drop the connection
			}
			msg = make([]byte, n)
			if _, err := io.ReadFull(r, msg); err != nil {
				return
			}
		} else {
			line, err := readBoundedLine(r, MaxRecord)
			if errors.Is(err, errTooLong) {
				l.c.tooLong.Add(1)
				l.c.received.Add(1)
				l.q.put([]byte(`"syslog line too long"`))
				continue
			}
			if err != nil {
				return
			}
			msg = line
		}
		l.handle(trimCR(msg), Context{Now: l.cfg.Clock.Now().UTC(), Sender: sender, Sensor: sensor})
	}
}

var errTooLong = errors.New("line too long")

// readBoundedLine reads up to the next newline; a longer line is consumed
// and reported as errTooLong.
func readBoundedLine(r *bufio.Reader, max int) ([]byte, error) {
	var buf []byte
	tooLong := false
	for {
		chunk, err := r.ReadSlice('\n')
		if !tooLong {
			buf = append(buf, chunk...)
			if len(buf) > max+1 {
				tooLong, buf = true, nil
			}
		}
		switch {
		case err == nil:
			if tooLong {
				return nil, errTooLong
			}
			return buf[:len(buf)-1], nil
		case errors.Is(err, bufio.ErrBufferFull):
			continue
		default:
			return nil, err
		}
	}
}
