package connect

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
)

// KindProbe is an outbound availability and certificate check of a website
// the instance watches (audit AUD-04): one GET of a declared URL on an
// interval, turned into one "http.check" event. It reads the status, the
// response time and the TLS certificate, never the page body.
const KindProbe Kind = "probe"

// Probe certificate states (attribute cert_state).
const (
	CertOK      = "ok"
	CertSoon    = "soon"    // expires within CertWarnDays
	CertExpired = "expired" // past its end of validity
	CertInvalid = "invalid" // refused by verification (wrong name, unknown issuer...)
)

// CertWarnDays is the warning horizon for a certificate about to expire.
const CertWarnDays = 30

// ProbeConfig configures a website probe.
type ProbeConfig struct {
	Source   string
	URL      string // https (or http) URL of the site; no credentials
	Host     string // monitored host the events are about (an asset of the mandate)
	Interval time.Duration
	Client   *http.Client
	Clock    monitor.Clock
	Sleep    Sleep
}

// Probe checks a website on an interval.
type Probe struct {
	cfg ProbeConfig
	u   *url.URL
	n   int
	c   counters
}

// NewProbe checks the configuration.
func NewProbe(cfg ProbeConfig) (*Probe, error) {
	u, err := url.Parse(cfg.URL)
	if err != nil || u.Host == "" || u.User != nil || (u.Scheme != "https" && u.Scheme != "http") {
		return nil, errors.New("connect: a probe needs an http(s) URL without credentials")
	}
	if cfg.Host == "" || cfg.Clock == nil {
		return nil, errors.New("connect: a probe needs a host and a clock")
	}
	if cfg.Interval == 0 {
		cfg.Interval = time.Minute
	}
	if cfg.Interval < 30*time.Second || cfg.Interval > time.Hour {
		return nil, errors.New("connect: a probe interval must be 30 s to 1 h")
	}
	if cfg.Client == nil {
		cfg.Client = &http.Client{
			Timeout: 15 * time.Second,
			Transport: &http.Transport{
				Proxy:                  http.ProxyFromEnvironment,
				TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12},
				MaxResponseHeaderBytes: 64 << 10,
			},
			// The site answers at its URL; a redirect is reported, not followed.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
	}
	if cfg.Sleep == nil {
		cfg.Sleep = realSleep
	}
	return &Probe{cfg: cfg, u: u}, nil
}

func (p *Probe) ID() string   { return p.cfg.Source }
func (p *Probe) Stats() Stats { return p.c.snapshot() }

// Next waits for the interval (not before the first check) and returns one
// check event.
func (p *Probe) Next(ctx context.Context) ([][]byte, error) {
	if p.n > 0 {
		if err := p.cfg.Sleep(ctx, p.cfg.Interval); err != nil {
			return nil, err
		}
	}
	p.n++
	rec := p.check(ctx)
	p.c.received.Add(1)
	return [][]byte{rec}, nil
}

func (p *Probe) check(ctx context.Context) []byte {
	start := p.cfg.Clock.Now()
	attrs := map[string]string{"check": "availability", "url_host": p.u.Host}
	outcome := "success"
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, p.u.String(), nil)
	req.Header.Set("User-Agent", "GHOST-probe/1 (availability check)")
	resp, err := p.cfg.Client.Do(req)
	elapsed := p.cfg.Clock.Now().Sub(start)
	attrs["latency_ms"] = strconv.FormatInt(elapsed.Milliseconds(), 10)
	switch {
	case err != nil:
		outcome = "failure"
		attrs["error"] = probeError(err)
		var cerr *tls.CertificateVerificationError
		var uerr x509.UnknownAuthorityError
		var herr x509.HostnameError
		var ierr x509.CertificateInvalidError
		if errors.As(err, &cerr) || errors.As(err, &uerr) || errors.As(err, &herr) || errors.As(err, &ierr) {
			attrs["cert_state"] = CertInvalid
			if errors.As(err, &ierr) && ierr.Reason == x509.Expired {
				attrs["cert_state"] = CertExpired
			}
		}
	default:
		_, _ = io.CopyN(io.Discard, resp.Body, 64<<10)
		_ = resp.Body.Close()
		attrs["http_status"] = strconv.Itoa(resp.StatusCode)
		attrs["http_status_class"] = strconv.Itoa(resp.StatusCode/100) + "xx"
		if resp.StatusCode >= 500 {
			outcome = "failure"
		}
		if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
			left := resp.TLS.PeerCertificates[0].NotAfter.Sub(start)
			days := int(left.Hours() / 24)
			attrs["cert_days_left"] = strconv.Itoa(days)
			attrs["cert_state"] = CertOK
			if days <= CertWarnDays {
				attrs["cert_state"] = CertSoon
			}
		}
	}
	out, _ := v1{Time: stamp(start), Kind: "system", Action: "http.check", Outcome: outcome, Host: p.cfg.Host, Attrs: attrs}.marshal()
	return out
}

// probeError reduces an error to a fixed label (never a URL or a body).
func probeError(err error) string {
	var nerr net.Error
	var derr *net.DNSError
	var oerr *net.OpError
	switch {
	case errors.As(err, &derr):
		return "dns"
	case errors.As(err, &nerr) && nerr.Timeout():
		return "timeout"
	case strings.Contains(err.Error(), "certificate") || strings.Contains(err.Error(), "x509"):
		return "certificate"
	case errors.As(err, &oerr):
		return "connection"
	}
	return "request"
}
