// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package fingerprint

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/SamGhosted/SENTINEL/ghost/internal/egress"
)

// dialer is the part of *egress.Session the probe uses. The engine has no
// other way to reach the network: every address:port pair it connects to
// came from the token, and every connection is opened through it.
type dialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

// errFatal marks errors that must stop the whole execution: the egress
// controller refused or ended the session, the budget is spent, the token
// deadline is reached or the context ended. Anything else (refused port,
// timeout, no answer) is an observation about the service.
var errFatal = errors.New("fingerprint: execution stopped")

func fatal(ctx context.Context, err error) bool {
	return ctx.Err() != nil || errors.Is(err, egress.ErrDenied) || errors.Is(err, egress.ErrSessionEnded) ||
		errors.Is(err, egress.ErrRateExceeded) || errors.Is(err, egress.ErrTokenReused) ||
		errors.Is(err, egress.ErrTokenInvalid) ||
		// The engine never closes a connection before it is done with it: a
		// closed connection means the egress session cut it (kill switch,
		// expiry), not that the service went quiet.
		errors.Is(err, net.ErrClosed)
}

const (
	// userAgent identifies the engine; it carries no mandate identifier.
	userAgent = "ghost-fingerprint/0.1 (authorized security assessment engine)"

	maxBannerBytes = 256
	// maxField bounds any value copied from the target into the evidence.
	maxField = 120
	// maxHeaderBytes bounds what is read of an HTTP response head.
	maxHeaderBytes = 16 << 10
)

type prober struct {
	d              dialer
	pace           func(context.Context) error
	connectTimeout time.Duration
	readTimeout    time.Duration
	kinds          map[int]string // operator declarations; others follow the port convention
	budget         int            // connections still allowed in this execution
	now            func() time.Time
	deadline       time.Time // zero means none
}

type portState int

const (
	stateOpen portState = iota
	stateClosed
	stateNoResponse
)

// sweep fingerprints every port of every address, evenly paced, one
// connection at a time. The first fatal error stops the run and is
// returned; no partial evidence is produced (fail closed).
func (p *prober) sweep(ctx context.Context, addrs []netip.Addr, ports []int) ([]Host, Stats, error) {
	st := Stats{Addresses: len(addrs), PortsPerAddress: len(ports)}
	var hosts []Host
	for _, ip := range addrs {
		h := Host{Address: ip.String()}
		for _, port := range ports {
			state, svc, err := p.probe(ctx, ip, port)
			if err != nil {
				return nil, Stats{}, err
			}
			st.Attempts++
			switch state {
			case stateOpen:
				if svc.Service == unidentified {
					st.Unidentified++
				} else {
					st.Identified++
				}
				h.Services = append(h.Services, svc)
			case stateClosed:
				st.Closed++
			default:
				st.NoResponse++
			}
		}
		if len(h.Services) > 0 {
			hosts = append(hosts, h)
		}
	}
	return hosts, st, nil
}

// kindFor is the way a port is read: the operator's declaration, else the
// convention of its number, else a plain listen.
func (p *prober) kindFor(port int) string {
	if k, ok := p.kinds[port]; ok {
		return k
	}
	switch port {
	case 80, 8080:
		return kindHTTP
	case 443, 465, 636, 993, 995, 8443:
		return kindTLS
	}
	return kindBanner
}

func (p *prober) probe(ctx context.Context, ip netip.Addr, port int) (portState, Service, error) {
	if err := p.pace(ctx); err != nil {
		return 0, Service{}, fmt.Errorf("%w: %w", errFatal, err)
	}
	if p.budget <= 0 {
		return 0, Service{}, fmt.Errorf("%w: connection budget exhausted", errFatal)
	}
	p.budget--
	if !p.deadline.IsZero() && !p.now().Before(p.deadline) {
		return 0, Service{}, fmt.Errorf("%w: token deadline reached", errFatal)
	}
	dctx, cancel := context.WithTimeout(ctx, p.connectTimeout)
	defer cancel()
	conn, err := p.d.DialContext(dctx, "tcp", net.JoinHostPort(ip.String(), strconv.Itoa(port)))
	if err != nil {
		if fatal(ctx, err) {
			return 0, Service{}, fmt.Errorf("%w: %w", errFatal, err)
		}
		if errors.Is(err, syscall.ECONNREFUSED) {
			return stateClosed, Service{}, nil
		}
		return stateNoResponse, Service{}, nil
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(p.connectTimeout + p.readTimeout))

	kind := p.kindFor(port)
	svc := Service{Port: port, Protocol: "tcp", Kind: kind}
	var rerr error
	switch kind {
	case kindTLS:
		rerr = p.readTLS(ctx, dctx, conn, ip, &svc)
	case kindHTTP:
		rerr = p.readHTTP(conn, ip, &svc)
	default:
		rerr = p.readBanner(conn, &svc)
	}
	if rerr != nil && fatal(ctx, rerr) {
		return 0, Service{}, fmt.Errorf("%w: %w", errFatal, rerr)
	}
	if svc.Service == "" {
		// Nothing identified it by itself: the port convention is a
		// hypothesis, never a proof.
		if n := nameForPort(port); n != "" {
			svc.Service, svc.Confidence = n, ConfProbable
		} else {
			svc.Service, svc.Confidence = unidentified, ConfProbable
		}
	}
	return stateOpen, svc, nil
}

const unidentified = "unidentified"

// readBanner reads the greeting the server volunteers. Nothing is sent.
func (p *prober) readBanner(conn net.Conn, svc *Service) error {
	_ = conn.SetReadDeadline(time.Now().Add(p.readTimeout))
	buf := make([]byte, 0, maxBannerBytes)
	one := make([]byte, 64)
	var rerr error
	for len(buf) < maxBannerBytes && !strings.ContainsAny(string(buf), "\r\n") {
		n, err := conn.Read(one)
		buf = append(buf, one[:min(n, maxBannerBytes-len(buf))]...)
		if err != nil {
			rerr = err
			break
		}
	}
	if len(buf) == 0 {
		return rerr
	}
	line := string(buf)
	if i := strings.IndexAny(line, "\r\n"); i >= 0 {
		line = line[:i]
	}
	svc.Banner = oneLine(line)
	svc.Service, svc.Confidence, svc.Version = identify(svc.Banner)
	if svc.Service == "" {
		// An unrecognized greeting is kept (bounded), not interpreted.
		svc.Service, svc.Confidence = "", ""
	}
	return nil
}

// readHTTP sends one fixed HEAD request (no body can follow a HEAD
// response) and keeps the Server header.
func (p *prober) readHTTP(rw io.ReadWriter, ip netip.Addr, svc *Service) error {
	host := ip.String()
	if ip.Is6() {
		host = "[" + host + "]"
	}
	req := "HEAD / HTTP/1.1\r\nHost: " + host + "\r\nUser-Agent: " + userAgent + "\r\nAccept: */*\r\nConnection: close\r\n\r\n"
	if _, err := rw.Write([]byte(req)); err != nil {
		return err
	}
	br := bufio.NewReaderSize(io.LimitReader(rw, maxHeaderBytes), 4<<10)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodHead})
	if err != nil {
		return err
	}
	_ = resp.Body.Close() // HEAD: no body; nothing is read
	svc.Service, svc.Confidence = "http", ConfConfirmed
	if s := oneLine(resp.Header.Get("Server")); s != "" {
		svc.Banner = s
		svc.Version = firstToken(s)
	}
	return nil
}

// readTLS performs the standard handshake and records the negotiated
// version and the certificate's subject and issuer common names. On a port
// conventionally serving HTTP the HEAD request follows on the encrypted
// channel.
func (p *prober) readTLS(ctx, dctx context.Context, conn net.Conn, ip netip.Addr, svc *Service) error {
	// Certificate verification is off on purpose: the run describes what
	// the service presents, expired or self-signed included, and judges
	// nothing. TLS 1.0 and 1.1 are offered so that a legacy service shows
	// its real version instead of failing the handshake. No server name is
	// sent, and nothing sensitive crosses this connection.
	c := tls.Client(conn, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10}) // #nosec G402 -- read-only description of what the service presents; nothing is judged or sent after the handshake except a fixed HEAD request
	if err := c.HandshakeContext(dctx); err != nil {
		if fatal(ctx, err) {
			return err
		}
		return nil // open, but no TLS handshake: claim nothing
	}
	cs := c.ConnectionState()
	svc.TLS = &TLSInfo{Version: tls.VersionName(cs.Version)}
	if len(cs.PeerCertificates) > 0 {
		leaf := cs.PeerCertificates[0]
		svc.TLS.Subject = oneLine(leaf.Subject.CommonName)
		svc.TLS.Issuer = oneLine(leaf.Issuer.CommonName)
	}
	svc.Service, svc.Confidence = "tls", ConfConfirmed
	if nameForPort(svc.Port) == "http" {
		var h Service
		if err := p.readHTTP(c, ip, &h); err != nil {
			if fatal(ctx, err) {
				return err
			}
			return nil
		}
		svc.Service, svc.Banner, svc.Version = "https", h.Banner, h.Version
	}
	return nil
}

// identify names the service from its greeting. An unknown greeting yields
// an empty service. The version is the product token the greeting carries,
// when it has a standard place for one.
func identify(banner string) (service, confidence, version string) {
	switch {
	case strings.HasPrefix(banner, "SSH-"):
		// SSH-protoversion-softwareversion [comments]
		rest := strings.TrimPrefix(banner, "SSH-")
		if _, sw, ok := strings.Cut(rest, "-"); ok {
			version = firstToken(sw)
		}
		return "ssh", ConfConfirmed, version
	case strings.HasPrefix(banner, "RFB "):
		// VNC: "RFB 003.008" announces the protocol version.
		return "vnc", ConfConfirmed, strings.TrimPrefix(banner, "RFB ")
	case strings.HasPrefix(banner, "HTTP/"):
		return "http", ConfConfirmed, ""
	case strings.HasPrefix(banner, "+OK"):
		return "pop3", ConfConfirmed, ""
	case strings.HasPrefix(banner, "* OK"), strings.HasPrefix(banner, "* PREAUTH"):
		return "imap", ConfConfirmed, ""
	case strings.HasPrefix(banner, "220"):
		up := strings.ToUpper(banner)
		switch {
		case strings.Contains(up, "SMTP"):
			return "smtp", ConfConfirmed, ""
		case strings.Contains(up, "FTP"):
			return "ftp", ConfConfirmed, ""
		}
	}
	return "", "", ""
}

func firstToken(s string) string {
	if f := strings.Fields(s); len(f) > 0 {
		return f[0]
	}
	return ""
}

// nameForPort is the conventional service of a well-known port: a
// hypothesis, never a proof.
func nameForPort(port int) string {
	switch port {
	case 21, 2121:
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

// oneLine bounds and sanitizes a value the target put in a banner, header or
// certificate: control characters (including "\r" and "\n", which would let
// a hostile value smuggle a second line into the evidence) are removed or
// become a space, the result is valid UTF-8, and it is cut to maxField bytes
// on a rune boundary.
func oneLine(s string) string {
	s = strings.Map(func(r rune) rune {
		switch {
		case r == '\r' || r == '\n' || r == '\t':
			return ' '
		case r < 0x20 || r == 0x7f:
			return -1
		default:
			return r
		}
	}, s)
	s = strings.ToValidUTF8(s, "")
	s = strings.TrimSpace(s)
	if len(s) <= maxField {
		return s
	}
	cut := maxField
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "…"
}
