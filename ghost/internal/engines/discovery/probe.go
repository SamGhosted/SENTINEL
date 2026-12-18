// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package discovery

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/SamGhosted/SENTINEL/ghost/internal/egress"
)

// dialer is the part of *egress.Session the probe uses. The engine has no
// other way to reach the network.
type dialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

// errFatal marks errors that must stop the whole execution: the egress
// controller refused the connection or ended the session (fail closed), the
// budget is spent or the context ended. Anything else (refused port,
// timeout) is an observation.
var errFatal = errors.New("discovery: execution stopped")

func fatal(ctx context.Context, err error) bool {
	return ctx.Err() != nil || errors.Is(err, egress.ErrDenied) || errors.Is(err, egress.ErrSessionEnded) ||
		errors.Is(err, egress.ErrRateExceeded) || errors.Is(err, egress.ErrTokenReused) ||
		errors.Is(err, egress.ErrTokenInvalid) ||
		// The engine never closes a connection before it is done with it:
		// a closed connection means the egress session cut it (kill switch,
		// expiry), not that the service went quiet.
		errors.Is(err, net.ErrClosed)
}

const (
	maxBannerBytes = 256
	maxBannerChars = 120

	// Bounds on what a TLS service (untrusted) puts in the evidence.
	maxTLSField = 200 // subject, issuer: bytes
	maxTLSNames = 20  // names kept per certificate
	maxDNSName  = 253 // RFC 1035
)

// tlsPorts are the ports where the service speaks TLS first: a handshake is
// the only thing it exposes.
var tlsPorts = map[int]bool{443: true, 465: true, 636: true, 993: true, 995: true, 8443: true}

type prober struct {
	d              dialer
	pace           func(context.Context) error // safe for concurrent use
	connectTimeout time.Duration
	bannerWait     time.Duration
	tlsFirst       map[int]bool
	// parallel is the number of addresses probed at the same time (at most
	// one connection at a time per address); <= 0 means 1.
	parallel int
	// now and deadline: no connection is started unless it can end before
	// deadline (the token's expiry, minus a margin). A zero deadline means
	// none; a nil now is time.Now.
	now      func() time.Time
	deadline time.Time

	mu     sync.Mutex
	budget int // connections still allowed in this execution
}

type portState int

const (
	stateOpen portState = iota
	stateClosed
	stateNoResponse
	// stateUnreachable: the address does not exist on the link (no ARP or
	// NDP answer): its remaining ports are not worth a connection.
	stateUnreachable
	stateNotProbed
)

type observation struct {
	state portState
	svc   Service
}

type hostResult struct {
	host Host
	st   Stats
	err  error
}

// sweep probes every address and port, evenly paced. Addresses are probed a
// few at a time, ports of one address one after the other: a host never sees
// more than one connection of the engine at once. A host that leaves
// `silentLimit` consecutive connections unanswered is left alone. The first
// fatal error stops every probe and is returned; the observations are then
// dropped (fail closed).
func (p *prober) sweep(ctx context.Context, addrs []netip.Addr, ports []int) ([]Host, Stats, error) {
	st := Stats{Addresses: len(addrs), PortsPerAddress: len(ports)}
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)

	results := make([]hostResult, len(addrs))
	next := make(chan int)
	workers := min(max(p.parallel, 1), max(len(addrs), 1))
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range next {
				r := p.host(ctx, addrs[i], ports)
				results[i] = r
				if r.err != nil {
					cancel(r.err) // the first cause wins
				}
			}
		}()
	}
feed:
	for i := range addrs {
		select {
		case next <- i:
		case <-ctx.Done():
			break feed
		}
	}
	close(next)
	wg.Wait()

	if ctx.Err() != nil {
		cause := context.Cause(ctx)
		if !errors.Is(cause, errFatal) {
			cause = fmt.Errorf("%w: %w", errFatal, cause)
		}
		return nil, st, cause
	}
	var hosts []Host
	for _, r := range results {
		st.add(r.st)
		if len(r.host.Services) > 0 || r.host.ClosedPorts > 0 {
			r.host.State = "up"
			st.HostsUp++
			hosts = append(hosts, r.host)
		}
	}
	return hosts, st, nil
}

// host probes the ports of one address, one after the other.
func (p *prober) host(ctx context.Context, ip netip.Addr, ports []int) hostResult {
	r := hostResult{host: Host{Address: ip.String()}}
	silent, answered := 0, false
	ports = probeOrder(ports)
	for i, port := range ports {
		// Only an address that has answered nothing yet is left alone: on a
		// host that answers, a few filtered ports in a row are no reason to
		// stop (lab correction C30: Metasploitable lost every port after
		// 139 to three silent ports in the 57-port profile).
		if silent >= silentLimit && !answered {
			r.st.SkippedSilent += len(ports) - i
			break
		}
		obs, err := p.probe(ctx, ip, port)
		if err != nil {
			r.err = err
			return r
		}
		switch obs.state {
		case stateNotProbed:
			// Not enough token lifetime left: the remaining ports are not
			// attempted either.
			r.st.NotProbed += len(ports) - i
			return r
		case stateOpen:
			r.st.Attempts++
			silent, answered = 0, true
			r.st.Open++
			r.host.Services = append(r.host.Services, obs.svc)
		case stateClosed:
			r.st.Attempts++
			silent, answered = 0, true
			r.st.Closed++
			r.host.ClosedPorts++
		case stateUnreachable:
			r.st.Attempts++
			r.st.NoResponse++
			if !answered { // no machine at this address: stop here
				r.st.SkippedSilent += len(ports) - i - 1
				return r
			}
			silent++
		default:
			r.st.Attempts++
			silent++
			r.st.NoResponse++
		}
	}
	return r
}

func (p *prober) take() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.budget <= 0 {
		return false
	}
	p.budget--
	return true
}

func (p *prober) clock() time.Time {
	if p.now != nil {
		return p.now()
	}
	return time.Now()
}

// fits reports whether a connection started now ends before the deadline.
func (p *prober) fits() bool {
	return p.deadline.IsZero() || !p.clock().Add(p.connectTimeout+p.bannerWait).After(p.deadline)
}

// probe makes one connection to ip:port through the egress session and
// observes what the service exposes by itself. Nothing is sent, except the
// TLS ClientHello on the TLS ports.
func (p *prober) probe(ctx context.Context, ip netip.Addr, port int) (observation, error) {
	if err := p.pace(ctx); err != nil {
		return observation{}, fmt.Errorf("%w: %w", errFatal, err)
	}
	if !p.fits() {
		return observation{state: stateNotProbed}, nil
	}
	if !p.take() {
		return observation{}, fmt.Errorf("%w: connection budget exhausted", errFatal)
	}
	dctx, cancel := context.WithTimeout(ctx, p.connectTimeout)
	defer cancel()
	conn, err := p.d.DialContext(dctx, "tcp", net.JoinHostPort(ip.String(), strconv.Itoa(port)))
	if err != nil {
		if fatal(ctx, err) {
			return observation{}, fmt.Errorf("%w: %w", errFatal, err)
		}
		if errors.Is(err, syscall.ECONNREFUSED) {
			return observation{state: stateClosed}, nil // the host answered: it is up
		}
		if errors.Is(err, syscall.EHOSTUNREACH) || errors.Is(err, syscall.ENETUNREACH) {
			return observation{state: stateUnreachable}, nil
		}
		return observation{state: stateNoResponse}, nil
	}
	defer func() { _ = conn.Close() }()
	svc := Service{Port: port, Protocol: "tcp"}

	if p.tlsFirst[port] {
		_ = conn.SetDeadline(time.Now().Add(p.connectTimeout))
		// Certificate verification is off: the map must also describe
		// expired or self-signed services; for the same reason TLS 1.0 and
		// 1.1 are offered, so that a legacy service shows what it is
		// instead of failing the handshake. No server name is sent and
		// nothing is sent after the handshake (the connection is dropped
		// without even a close_notify).
		c := tls.Client(conn, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10}) // #nosec G402 -- discovery only, nothing sent after the handshake
		if err := c.HandshakeContext(dctx); err != nil {
			if fatal(ctx, err) {
				return observation{}, fmt.Errorf("%w: %w", errFatal, err)
			}
			// Port open, but no TLS handshake: say so, claim nothing.
			svc.Service, svc.Confidence = nameForPort(port), ConfProbable
			if svc.Service == "" {
				svc.Service, svc.Confidence = "unidentified", ConfTheoretical
			}
			svc.Notes = "TCP port open; no TLS handshake completed"
			return observation{state: stateOpen, svc: svc}, nil
		}
		svc.TLS = describeTLS(c.ConnectionState())
		svc.Service, svc.Confidence = "tls", ConfConfirmed
		if n := nameForPort(port); n != "" {
			svc.Notes = "expected application on this port: " + n
		}
		return observation{state: stateOpen, svc: svc}, nil
	}

	// Plain port: listen only. Services such as SSH, SMTP, FTP, POP3 and
	// IMAP introduce themselves; the others stay silent and are not asked.
	_ = conn.SetReadDeadline(time.Now().Add(p.bannerWait))
	buf := make([]byte, maxBannerBytes)
	n, rerr := conn.Read(buf)
	if rerr != nil && n == 0 && fatal(ctx, rerr) {
		return observation{}, fmt.Errorf("%w: %w", errFatal, rerr)
	}
	if n > 0 {
		raw := buf[:n]
		sum := sha256.Sum256(raw)
		svc.Banner = cleanBanner(raw)
		svc.BannerSHA256 = hex.EncodeToString(sum[:])
		svc.Service, svc.Confidence = identify(svc.Banner, port)
		return observation{state: stateOpen, svc: svc}, nil
	}
	svc.Service, svc.Confidence = nameForPort(port), ConfProbable
	if svc.Service == "" {
		svc.Service, svc.Confidence = "unidentified", ConfTheoretical
	}
	svc.Notes = "TCP port open; the service sent nothing on its own, nothing was asked"
	return observation{state: stateOpen, svc: svc}, nil
}

// cleanBanner keeps the first line, printable ASCII only, bounded.
func cleanBanner(raw []byte) string {
	line := string(raw)
	if i := strings.IndexAny(line, "\r\n"); i >= 0 {
		line = line[:i]
	}
	var b strings.Builder
	for _, r := range line {
		if r >= 0x20 && r < 0x7f {
			b.WriteRune(r)
		} else {
			b.WriteByte('.')
		}
		if b.Len() >= maxBannerChars {
			break
		}
	}
	return b.String()
}

// cleanField makes a certificate field (untrusted) safe and bounded:
// printable characters only, at most maxTLSField bytes, cut on a rune
// boundary.
func cleanField(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r == utf8.RuneError || !unicode.IsPrint(r) {
			r = '.'
		}
		if b.Len()+utf8.RuneLen(r) > maxTLSField {
			b.WriteString("…")
			break
		}
		b.WriteRune(r)
	}
	return b.String()
}

// dnsName returns the name in lower case if it is a plausible DNS name
// (optionally a wildcard), or "" otherwise. Certificates are untrusted: a
// name that is not a DNS name is not a candidate (§4.4).
func dnsName(s string) string {
	s = strings.TrimSuffix(strings.ToLower(s), ".")
	if s == "" || len(s) > maxDNSName {
		return ""
	}
	labels := strings.Split(s, ".")
	if len(labels) < 2 {
		return ""
	}
	for i, l := range labels {
		if l == "*" && i == 0 {
			continue
		}
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return ""
		}
		for j := 0; j < len(l); j++ {
			c := l[j]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return ""
			}
		}
	}
	return s
}

func describeTLS(cs tls.ConnectionState) *TLSInfo {
	t := &TLSInfo{Version: tls.VersionName(cs.Version), CipherSuite: tls.CipherSuiteName(cs.CipherSuite)}
	if len(cs.PeerCertificates) == 0 {
		return t
	}
	leaf := cs.PeerCertificates[0]
	sum := sha256.Sum256(leaf.Raw)
	t.LeafSHA256 = hex.EncodeToString(sum[:])
	t.Subject = cleanField(leaf.Subject.CommonName)
	t.Issuer = cleanField(leaf.Issuer.CommonName)
	t.NotAfter = leaf.NotAfter.UTC().Format(time.RFC3339)
	set := map[string]bool{}
	for _, n := range leaf.DNSNames {
		if d := dnsName(n); d != "" {
			set[d] = true
		}
	}
	for n := range set {
		t.Names = append(t.Names, n)
	}
	sort.Strings(t.Names)
	if omitted := len(leaf.DNSNames) - min(len(t.Names), maxTLSNames); omitted > 0 {
		t.NamesOmitted = omitted
	}
	if len(t.Names) > maxTLSNames {
		t.Names = t.Names[:maxTLSNames]
	}
	return t
}

// identify names the service from what it said. A banner that matches a
// known greeting is confirmed; anything else falls back to the port
// convention, as a hypothesis.
func identify(banner string, port int) (string, string) {
	switch {
	case strings.HasPrefix(banner, "SSH-"):
		return "ssh", ConfConfirmed
	case strings.HasPrefix(banner, "HTTP/"):
		return "http", ConfConfirmed
	case strings.HasPrefix(banner, "+OK"):
		return "pop3", ConfConfirmed
	case strings.HasPrefix(banner, "* OK"), strings.HasPrefix(banner, "* PREAUTH"):
		return "imap", ConfConfirmed
	case strings.HasPrefix(banner, "220"):
		up := strings.ToUpper(banner)
		switch {
		case strings.Contains(up, "SMTP"):
			return "smtp", ConfConfirmed
		case strings.Contains(up, "FTP"):
			return "ftp", ConfConfirmed
		}
		if n := nameForPort(port); n == "smtp" || n == "ftp" {
			return n, ConfProbable
		}
		return "unidentified", ConfTheoretical
	}
	if n := nameForPort(port); n != "" {
		return n, ConfProbable
	}
	return "unidentified", ConfTheoretical
}

// nameForPort is the conventional service of a well-known port: a
// hypothesis, never a proof.
func nameForPort(port int) string {
	switch port {
	case 21:
		return "ftp"
	case 22:
		return "ssh"
	case 25, 465, 587:
		return "smtp"
	case 80, 8080, 443, 8443:
		return "http"
	case 110, 995:
		return "pop3"
	case 143, 993:
		return "imap"
	case 636:
		return "ldap"
	}
	return ""
}

// likelyOpen are the ports most often open, tried first on each address:
// a host behind a firewall that drops closed ports stays silent on 21, 22
// and 23 and would be left alone before its web ports were tried (lab
// correction C31). The report sorts services by port, whatever the order.
var likelyOpen = []int{80, 443, 22, 445, 3389, 8080, 8443, 3000, 5000, 8000, 8888, 25, 53, 139, 21, 3306, 5432, 5900}

// probeOrder returns ports with the likely open ones first, the others in
// their given order; no port is added or dropped.
func probeOrder(ports []int) []int {
	in := make(map[int]bool, len(ports))
	for _, p := range ports {
		in[p] = true
	}
	out := make([]int, 0, len(ports))
	first := map[int]bool{}
	for _, p := range likelyOpen {
		if in[p] {
			out = append(out, p)
			first[p] = true
		}
	}
	for _, p := range ports {
		if !first[p] {
			out = append(out, p)
		}
	}
	return out
}
