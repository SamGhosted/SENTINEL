// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package connect

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"github.com/SamGhosted/SENTINEL/ghost/internal/pqtls"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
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
	// Scripts, for a page that must not change silently (the payment page
	// of a shop): the page is read (at most MaxProbePage) and every
	// external script domain it loads becomes an "http.script" event, so
	// that a script injected from a new domain (card skimming) is noticed
	// by the web.page-new-script-domain rule. Inline scripts are hashed in
	// the check event (scripts_digest) without raising alerts.
	Scripts bool
	Client  *http.Client
	Clock   monitor.Clock
	Sleep   Sleep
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
				TLSClientConfig:        pqtls.Prefer(&tls.Config{MinVersion: tls.VersionTLS12}),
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
	recs := p.check(ctx)
	p.c.received.Add(uint64(len(recs)))
	return recs, nil
}

// MaxProbePage bounds what is read of a page whose scripts are watched.
const MaxProbePage = 2 << 20

var (
	scriptSrcRE    = regexp.MustCompile(`(?is)<script\b[^>]*\bsrc\s*=\s*["']?([^"'\s>]+)`)
	scriptInlineRE = regexp.MustCompile(`(?is)<script\b([^>]*)>(.*?)</script>`)
)

// pageScripts returns the external script domains a page loads (sorted,
// deduplicated, at most 100) and a digest of its inline scripts.
func pageScripts(base *url.URL, body []byte) ([]string, string) {
	seen := map[string]bool{}
	for _, m := range scriptSrcRE.FindAllSubmatch(body, 500) {
		u, err := base.Parse(string(m[1]))
		if err != nil || u.Hostname() == "" {
			continue
		}
		h := strings.ToLower(u.Hostname())
		if h != strings.ToLower(base.Hostname()) && len(seen) < 100 {
			seen[h] = true
		}
	}
	var domains []string
	for h := range seen {
		domains = append(domains, h)
	}
	sort.Strings(domains)
	sum := sha256.New()
	for _, m := range scriptInlineRE.FindAllSubmatch(body, 500) {
		if !bytes.Contains(bytes.ToLower(m[1]), []byte("src")) {
			sum.Write(bytes.TrimSpace(m[2]))
			sum.Write([]byte{0})
		}
	}
	return domains, hex.EncodeToString(sum.Sum(nil))[:16]
}

func (p *Probe) check(ctx context.Context) [][]byte {
	start := p.cfg.Clock.Now()
	attrs := map[string]string{"check": "availability", "url_host": p.u.Host}
	var extra [][]byte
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
		var page []byte
		if p.cfg.Scripts && resp.StatusCode/100 == 2 {
			page, _ = io.ReadAll(io.LimitReader(resp.Body, MaxProbePage))
		} else {
			_, _ = io.CopyN(io.Discard, resp.Body, 64<<10)
		}
		_ = resp.Body.Close()
		if page != nil {
			domains, digest := pageScripts(p.u, page)
			attrs["scripts_external"] = strconv.Itoa(len(domains))
			attrs["scripts_digest"] = digest
			for _, d := range domains {
				ev, ok := v1{Time: stamp(start), Kind: "system", Action: "http.script", Outcome: "success", Host: p.cfg.Host,
					Attrs: map[string]string{"domain": d, "url_host": p.u.Host, "url_path": truncPath(p.u.Path)}}.marshal()
				if ok {
					extra = append(extra, ev)
				}
			}
		}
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
	return append([][]byte{out}, extra...)
}

func truncPath(p string) string {
	if len(p) > 200 {
		return p[:200]
	}
	if p == "" {
		return "/"
	}
	return p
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
