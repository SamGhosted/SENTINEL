// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package cbom

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/egress"
)

// dialer is the part of *egress.Session the probe uses. The engine has no
// other way to reach the network.
type dialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

var tlsVersions = []struct {
	id   uint16
	name string
}{
	{tls.VersionTLS10, "TLS 1.0"},
	{tls.VersionTLS11, "TLS 1.1"},
	{tls.VersionTLS12, "TLS 1.2"},
	{tls.VersionTLS13, "TLS 1.3"},
}

// errFatal marks errors that must stop the whole execution: the egress
// controller refused the connection (fail closed), or the context ended.
// Anything else (connection refused, timeout, handshake refusal) is an
// observation about the service.
var errFatal = errors.New("cbom: execution stopped")

// fatal reports whether err, returned by the egress session at connection
// time or while a handshake reads or writes, means the authorization no
// longer holds. Every refusal of the egress controller is fatal, including a
// token that has become invalid: the engine must stop, not record the
// service as unreachable.
func fatal(ctx context.Context, err error) bool {
	return ctx.Err() != nil || errors.Is(err, egress.ErrDenied) || errors.Is(err, egress.ErrSessionEnded) ||
		errors.Is(err, egress.ErrRateExceeded) || errors.Is(err, egress.ErrTokenReused) ||
		errors.Is(err, egress.ErrTokenInvalid)
}

type prober struct {
	d       dialer
	pace    func(context.Context) error
	timeout time.Duration
	roots   *x509.CertPool
	now     time.Time
	budget  int // connections still allowed in this execution
}

// handshake opens one connection to addr through the egress session and
// completes (or fails) one TLS handshake with cfg. No application data is
// sent. A nil state with a nil error cannot happen.
func (p *prober) handshake(ctx context.Context, addr string, cfg *tls.Config) (*tls.ConnectionState, error) {
	if p.budget <= 0 {
		return nil, fmt.Errorf("%w: connection budget exhausted", errFatal)
	}
	p.budget--
	if err := p.pace(ctx); err != nil {
		return nil, fmt.Errorf("%w: %v", errFatal, err)
	}
	dctx, cancel := context.WithTimeout(ctx, p.timeout)
	defer cancel()
	conn, err := p.d.DialContext(dctx, "tcp", addr)
	if err != nil {
		if fatal(ctx, err) {
			return nil, fmt.Errorf("%w: %v", errFatal, err)
		}
		return nil, fmt.Errorf("connect: %w", err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(p.timeout))
	c := tls.Client(conn, cfg)
	if err := c.HandshakeContext(dctx); err != nil {
		if fatal(ctx, err) {
			return nil, fmt.Errorf("%w: %v", errFatal, err)
		}
		return nil, fmt.Errorf("handshake: %w", err)
	}
	st := c.ConnectionState()
	return &st, nil
}

// baseConfig is a client configuration for an inventory handshake. The
// peer's certificate is NOT verified during the handshake: an inventory must
// also describe expired, self-signed or mismatched certificates. The chain is
// evaluated afterwards (evaluateChain) and nothing is sent after the
// handshake, so skipping verification exposes no data.
func baseConfig(sni string) *tls.Config {
	return &tls.Config{
		ServerName:         sni,
		InsecureSkipVerify: true, // #nosec G402 -- inventory only, chain evaluated afterwards, nothing sent
		NextProtos:         nil,
	}
}

// inventoryEndpoint probes one address:port and returns its inventory. An
// error means the execution must stop (errFatal); an unreachable or
// non-TLS service is reported in the Endpoint.
func (p *prober) inventoryEndpoint(ctx context.Context, target, ip string, port int, sni string) (Endpoint, error) {
	ep := Endpoint{
		Source: SourceActive, Target: target, Address: ip, Port: port, SNI: sni,
		Trust: "not evaluated", HostnameMatch: "not evaluated",
	}
	addr := net.JoinHostPort(ip, strconv.Itoa(port))

	// 1. Default client hello: certificate chain and preferred group.
	st, err := p.handshake(ctx, addr, baseConfig(sni))
	if err != nil {
		if errors.Is(err, errFatal) {
			return ep, err
		}
		ep.Notes = append(ep.Notes, "no TLS handshake completed with a default client: "+oneLine(err.Error()))
	} else {
		ep.Reachable = true
		ep.DefaultGroup = groupName(st.CurveID)
		chain := st.PeerCertificates
		if _, cut := capChain(chain); cut {
			ep.Notes = append(ep.Notes, fmt.Sprintf("the service presented %d certificates; only the first %d are described", len(chain), maxChain))
		}
		ep.Chain = describeChain(chain, p.now)
		ep.Trust, ep.HostnameMatch = evaluateChain(chain, sni, p.roots, p.now)
	}

	// 2. Version by version, then suite by suite for the versions where the
	// client can choose.
	for _, v := range tlsVersions {
		cfg := baseConfig(sni)
		cfg.MinVersion, cfg.MaxVersion = v.id, v.id
		st, err := p.handshake(ctx, addr, cfg)
		res := ProtocolResult{Version: v.name}
		switch {
		case err == nil:
			res.Accepted = true
			ep.Reachable = true
			if v.id == tls.VersionTLS13 {
				res.CipherSuites = []string{tls.CipherSuiteName(st.CipherSuite)}
			}
		case errors.Is(err, errFatal):
			return ep, err
		}
		if res.Accepted && v.id != tls.VersionTLS13 {
			suites, err := p.suites(ctx, addr, sni, v.id)
			if err != nil {
				return ep, err
			}
			res.CipherSuites = suites
		}
		ep.Protocols = append(ep.Protocols, res)
	}

	// 3. Post-quantum hybrid key exchange: does the service complete a
	// TLS 1.3 handshake when offered nothing but X25519MLKEM768?
	if ep.Reachable {
		cfg := baseConfig(sni)
		cfg.MinVersion = tls.VersionTLS13
		cfg.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
		st, err := p.handshake(ctx, addr, cfg)
		switch {
		case err == nil:
			ep.PQHybrid = st.CurveID == tls.X25519MLKEM768
		case errors.Is(err, errFatal):
			return ep, err
		}
	}
	if !ep.Reachable {
		ep.Notes = append(ep.Notes, "service not reachable over TLS on this port")
	}
	return ep, nil
}

// maxHandshakesPerEndpoint is the most connections inventoryEndpoint can
// open for one address and port.
func maxHandshakesPerEndpoint() int {
	n := 1 + len(tlsVersions) + 1 // default, one per version, hybrid group
	for _, v := range tlsVersions {
		if v.id == tls.VersionTLS13 {
			continue
		}
		for _, cs := range append(tls.CipherSuites(), tls.InsecureCipherSuites()...) {
			if slices.Contains(cs.SupportedVersions, v.id) {
				n++
			}
		}
	}
	return n
}

// suites lists the cipher suites accepted by the service for a TLS version
// up to 1.2, by offering the suites supported by the Go client one at a time
// (secure and insecure ones; nothing is negotiated beyond the handshake).
func (p *prober) suites(ctx context.Context, addr, sni string, version uint16) ([]string, error) {
	var cands []*tls.CipherSuite
	cands = append(cands, tls.CipherSuites()...)
	cands = append(cands, tls.InsecureCipherSuites()...)
	var out []string
	for _, cs := range cands {
		if !slices.Contains(cs.SupportedVersions, version) {
			continue
		}
		cfg := baseConfig(sni)
		cfg.MinVersion, cfg.MaxVersion = version, version
		cfg.CipherSuites = []uint16{cs.ID} // #nosec G402 -- probing which suites the service accepts
		st, err := p.handshake(ctx, addr, cfg)
		switch {
		case err == nil:
			if st.CipherSuite == cs.ID {
				out = append(out, cs.Name)
			}
		case errors.Is(err, errFatal):
			return nil, err
		}
	}
	sort.Strings(out)
	return out, nil
}

func groupName(id tls.CurveID) string {
	switch id {
	case 0:
		return "" // RSA key exchange or resumption: no group
	case tls.X25519MLKEM768:
		return "X25519MLKEM768"
	}
	return id.String()
}

// insecureSuite reports whether the named suite is flagged insecure by the
// Go standard library.
func insecureSuite(name string) bool {
	for _, cs := range tls.InsecureCipherSuites() {
		if cs.Name == name {
			return true
		}
	}
	return false
}

// rsaKeyExchange reports whether the suite has no forward secrecy (static
// RSA key exchange).
func rsaKeyExchange(name string) bool { return strings.HasPrefix(name, "TLS_RSA_WITH_") }

// weakCipher reports whether the suite's cipher or MAC is broken. The Go
// standard library also flags static-RSA suites as insecure; those are
// reported separately (no forward secrecy), not here.
func weakCipher(name string) bool {
	for _, bad := range []string{"RC4", "3DES", "NULL", "EXPORT", "_DES_", "MD5"} {
		if strings.Contains(name, bad) {
			return true
		}
	}
	return insecureSuite(name) && !rsaKeyExchange(name)
}
