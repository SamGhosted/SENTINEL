// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package apicu

import (
	"bytes"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// ProxyConfig is the HTTP side of the agent.
type ProxyConfig struct {
	Upstream       *url.URL       // the protected service
	MaxBody        int64          // request body bound (default 1 MiB)
	MaxRespInspect int64          // response bytes inspected by layer 7 (default 2 MiB)
	TrustedProxies []netip.Prefix // relays allowed to set X-Forwarded-For (a CDN, a load balancer)
	ErrorLog       *log.Logger
}

// Proxy is the reverse proxy that runs the chain.
type Proxy struct {
	cfg   ProxyConfig
	chain *Chain
	rp    *httputil.ReverseProxy
}

// NewProxy builds the proxy.
func NewProxy(cfg ProxyConfig, chain *Chain) (*Proxy, error) {
	if cfg.Upstream == nil || cfg.Upstream.Host == "" {
		return nil, errors.New("apicu: upstream required")
	}
	if cfg.MaxBody <= 0 {
		cfg.MaxBody = 1 << 20
	}
	if cfg.MaxRespInspect <= 0 {
		cfg.MaxRespInspect = 2 << 20
	}
	p := &Proxy{cfg: cfg, chain: chain}
	up := cfg.Upstream
	p.rp = &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(up)
			pr.Out.Host = pr.In.Host
			x := exchangeOf(pr.In.Context())
			pr.Out.Header.Del("X-Forwarded-For")
			if x != nil {
				pr.Out.Header.Set("X-Forwarded-For", x.Client.String())
				pr.Out.Header.Set("X-Request-Id", x.ID)
				if x.Identity != "" {
					pr.Out.Header.Set("X-Ghost-Identity", x.Identity)
				} else {
					pr.Out.Header.Del("X-Ghost-Identity") // never trust it from outside
				}
			}
			if x != nil && x.TLS {
				pr.Out.Header.Set("X-Forwarded-Proto", "https")
			}
			// Responses are inspected (layer 7): ask for them uncompressed.
			pr.Out.Header.Set("Accept-Encoding", "identity")
		},
		ModifyResponse: p.inspectResponse,
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if cfg.ErrorLog != nil {
				cfg.ErrorLog.Printf("upstream: %v", err)
			}
			w.WriteHeader(http.StatusBadGateway)
		},
		ErrorLog: cfg.ErrorLog,
	}
	return p, nil
}

// clientIP returns the real client: the connection's address, or, only when
// that address is a trusted relay, the right-most untrusted X-Forwarded-For hop.
func (p *Proxy) clientIP(r *http.Request) netip.Addr {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}
	}
	addr = addr.Unmap()
	if !p.trusted(addr) {
		return addr
	}
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(hops) - 1; i >= 0; i-- {
		a, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
		if err != nil {
			return addr // malformed chain: keep the relay itself
		}
		a = a.Unmap()
		if !p.trusted(a) {
			return a
		}
	}
	return addr
}

func (p *Proxy) trusted(a netip.Addr) bool {
	for _, pf := range p.cfg.TrustedProxies {
		if pf.Contains(a) {
			return true
		}
	}
	return false
}

func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	x := &Exchange{ID: NewID(), Req: r, Client: p.clientIP(r), TLS: r.TLS != nil, Start: time.Now()}
	if r.Body != nil && r.Body != http.NoBody {
		b, err := io.ReadAll(io.LimitReader(r.Body, p.cfg.MaxBody+1))
		_ = r.Body.Close()
		if err != nil {
			blockPage(w, x.ID, http.StatusBadRequest)
			return
		}
		x.Body = b
	}
	if d, ok := p.chain.Request(x); !ok {
		status := d.Status
		if status == 0 {
			status = http.StatusForbidden
		}
		blockPage(w, x.ID, status)
		return
	}
	r2 := r.WithContext(withExchange(r.Context(), x))
	r2.Body = io.NopCloser(bytes.NewReader(x.Body))
	r2.ContentLength = int64(len(x.Body))
	r2.Header.Del("Transfer-Encoding")
	r2.TransferEncoding = nil
	p.rp.ServeHTTP(w, r2)
}

func inspectable(h http.Header) bool {
	if h.Get("Content-Encoding") != "" && h.Get("Content-Encoding") != "identity" {
		return false
	}
	ct := strings.ToLower(h.Get("Content-Type"))
	for _, t := range []string{"text/", "json", "xml", "javascript", "x-www-form-urlencoded"} {
		if strings.Contains(ct, t) {
			return true
		}
	}
	return ct == ""
}

func (p *Proxy) inspectResponse(resp *http.Response) error {
	x := exchangeOf(resp.Request.Context())
	if x == nil {
		return nil
	}
	x.RespStatus, x.RespHeader = resp.StatusCode, resp.Header
	if inspectable(resp.Header) {
		b, err := io.ReadAll(io.LimitReader(resp.Body, p.cfg.MaxRespInspect+1))
		if err != nil {
			return err
		}
		if int64(len(b)) > p.cfg.MaxRespInspect { // too big to inspect: pass the rest through
			resp.Body = struct {
				io.Reader
				io.Closer
			}{io.MultiReader(bytes.NewReader(b), resp.Body), resp.Body}
			x.RespBody = b[:p.cfg.MaxRespInspect]
		} else {
			_ = resp.Body.Close()
			x.RespBody = b
			resp.Body = io.NopCloser(bytes.NewReader(b))
		}
	}
	if d, ok := p.chain.Response(x); !ok {
		_ = resp.Body.Close()
		msg := "Réponse retenue par la politique de sécurité du site.\nRéférence : " + x.ID + "\n"
		resp.StatusCode = http.StatusBadGateway
		if d.Status != 0 {
			resp.StatusCode = d.Status
		}
		resp.Header = http.Header{"Content-Type": {"text/plain; charset=utf-8"}, "Cache-Control": {"no-store"}}
		resp.Body = io.NopCloser(strings.NewReader(msg))
		resp.ContentLength = int64(len(msg))
		resp.Header.Set("Content-Length", strconv.Itoa(len(msg)))
	}
	securityHeaders(resp.Header, x.TLS)
	return nil
}

// securityHeaders adds what a browser needs, without overriding the site's
// own choices; it hides the server's software version.
func securityHeaders(h http.Header, tls bool) {
	set := func(k, v string) {
		if h.Get(k) == "" {
			h.Set(k, v)
		}
	}
	set("X-Content-Type-Options", "nosniff")
	set("Referrer-Policy", "strict-origin-when-cross-origin")
	set("X-Frame-Options", "SAMEORIGIN")
	if tls {
		set("Strict-Transport-Security", "max-age=31536000")
	}
	h.Del("Server")
	h.Del("X-Powered-By")
}

// HardenedServer returns an http.Server bounded against slow and oversized
// clients (slowloris, header floods).
func HardenedServer(addr string, h http.Handler, errLog *log.Logger) *http.Server {
	return &http.Server{
		Addr: addr, Handler: h, ErrorLog: errLog,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    32 << 10,
	}
}
