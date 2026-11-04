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
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/egress"
)

// dialer is the part of *egress.Session the probe uses. The engine has no
// other way to reach the network.
type dialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

// errFatal marks errors that must stop the whole execution: the egress
// controller refused the connection (fail closed), the budget is spent or
// the context ended. Anything else (refused port, timeout) is an observation.
var errFatal = errors.New("discovery: execution stopped")

func fatal(ctx context.Context, err error) bool {
	return ctx.Err() != nil || errors.Is(err, egress.ErrDenied) || errors.Is(err, egress.ErrSessionEnded) ||
		errors.Is(err, egress.ErrRateExceeded) || errors.Is(err, egress.ErrTokenReused) ||
		errors.Is(err, egress.ErrTokenInvalid)
}

const (
	maxBannerBytes = 256
	maxBannerChars = 120
)

// tlsPorts are the ports where the service speaks TLS first: a handshake is
// the only thing it exposes.
var tlsPorts = map[int]bool{443: true, 465: true, 636: true, 993: true, 995: true, 8443: true}

type prober struct {
	d              dialer
	pace           func(context.Context) error
	connectTimeout time.Duration
	bannerWait     time.Duration
	budget         int // connections still allowed in this execution
	tlsFirst       map[int]bool
}

type portState int

const (
	stateOpen portState = iota
	stateClosed
	stateNoResponse
)

type observation struct {
	state portState
	svc   Service
}

// sweep probes every address and port, host by host, evenly paced. A host
// that leaves `silentLimit` consecutive connections unanswered is left alone.
func (p *prober) sweep(ctx context.Context, addrs []netip.Addr, ports []int) ([]Host, Stats, error) {
	var hosts []Host
	st := Stats{Addresses: len(addrs), PortsPerAddress: len(ports)}
	for _, ip := range addrs {
		h := Host{Address: ip.String()}
		silent := 0
		for i, port := range ports {
			if silent >= silentLimit {
				st.SkippedSilent += len(ports) - i
				break
			}
			obs, err := p.probe(ctx, ip, port)
			if err != nil {
				return nil, st, err
			}
			st.Attempts++
			switch obs.state {
			case stateOpen:
				silent = 0
				st.Open++
				h.Services = append(h.Services, obs.svc)
			case stateClosed:
				silent = 0
				st.Closed++
				h.ClosedPorts++
			default:
				silent++
				st.NoResponse++
			}
		}
		if len(h.Services) > 0 || h.ClosedPorts > 0 {
			h.State = "up"
			st.HostsUp++
			hosts = append(hosts, h)
		}
	}
	return hosts, st, nil
}

// probe makes one connection to ip:port through the egress session and
// observes what the service exposes by itself. Nothing is sent, except the
// TLS ClientHello on the well-known TLS ports.
func (p *prober) probe(ctx context.Context, ip netip.Addr, port int) (observation, error) {
	if p.budget <= 0 {
		return observation{}, fmt.Errorf("%w: connection budget exhausted", errFatal)
	}
	p.budget--
	if err := p.pace(ctx); err != nil {
		return observation{}, fmt.Errorf("%w: %v", errFatal, err)
	}
	dctx, cancel := context.WithTimeout(ctx, p.connectTimeout)
	defer cancel()
	conn, err := p.d.DialContext(dctx, "tcp", net.JoinHostPort(ip.String(), strconv.Itoa(port)))
	if err != nil {
		if fatal(ctx, err) {
			return observation{}, fmt.Errorf("%w: %v", errFatal, err)
		}
		if errors.Is(err, syscall.ECONNREFUSED) {
			return observation{state: stateClosed}, nil // the host answered: it is up
		}
		return observation{state: stateNoResponse}, nil
	}
	defer func() { _ = conn.Close() }()
	svc := Service{Port: port, Protocol: "tcp"}

	if p.tlsFirst[port] {
		_ = conn.SetDeadline(time.Now().Add(p.connectTimeout))
		// Certificate verification is off: the map must also describe
		// expired or self-signed services. Nothing is sent afterwards.
		c := tls.Client(conn, &tls.Config{InsecureSkipVerify: true}) // #nosec G402 -- discovery only, nothing sent after the handshake
		if err := c.HandshakeContext(dctx); err != nil {
			if fatal(ctx, err) {
				return observation{}, fmt.Errorf("%w: %v", errFatal, err)
			}
			// Port open, but no TLS handshake: say so, claim nothing.
			svc.Service, svc.Confidence = nameForPort(port), ConfProbable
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
	if rerr != nil && n == 0 && ctx.Err() != nil {
		return observation{}, fmt.Errorf("%w: %v", errFatal, ctx.Err())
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
