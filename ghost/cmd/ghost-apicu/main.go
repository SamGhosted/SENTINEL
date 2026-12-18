// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Command ghost-apicu is the GHOST Apicu agent (docs/ghost/APICU.md): a
// firewall and WAF of eight stacked layers in front of a protected service,
// obeying a policy signed by the GHOST SaaS and reporting to it.
//
//	ghost-apicu -config /etc/ghost-apicu/agent.json
//
// It protects from the first second with a built-in default policy, then
// applies the signed policy the SaaS sends; a policy that does not verify
// or does not compile is refused and the previous one kept.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"github.com/SamGhosted/SENTINEL/ghost/internal/pqtls"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/apicu"
	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/trust"
)

type config struct {
	Agent       string `json:"agent"`
	SaaS        string `json:"saas"`
	TokenFile   string `json:"token_file"`
	TrustedKeys string `json:"trusted_keys"` // PEM file of the GHOST SaaS policy keys
	SaaSCA      string `json:"saas_ca"`      // pin the SaaS TLS authority (PEM); empty: system roots
	StateDir    string `json:"state_dir"`
	Upstream    string `json:"upstream"`
	ListenHTTPS string `json:"listen_https"`
	ListenHTTP  string `json:"listen_http"` // redirects to HTTPS when a certificate is set
	Cert        string `json:"cert"`
	Key         string `json:"key"`
	// ACME: obtain and renew the certificate automatically instead of cert/key.
	ACME           *trust.ACMEConfig `json:"acme"`
	TrustedProxies []string          `json:"trusted_proxies"`
	MaxBody        int64             `json:"max_body"`
	HostFirewall   bool              `json:"host_firewall"` // apply the policy's kernel rules (needs CAP_NET_ADMIN)
	SyncSeconds    int               `json:"sync_seconds"`
	// Gateway mode (E6): apply the policy's zone filter (needs
	// CAP_NET_ADMIN on the gateway machine); DNS filter for the zones.
	Gateway      bool   `json:"gateway"`
	DNSListen    string `json:"dns_listen"`    // e.g. 10.0.1.1:53
	DNSUpstream  string `json:"dns_upstream"`  // e.g. 9.9.9.9:53
	DNSBlocklist string `json:"dns_blocklist"` // domain list file, updated out of band
}

func main() {
	path := flag.String("config", "/etc/ghost-apicu/agent.json", "agent configuration")
	flag.Parse()
	lg := log.New(os.Stderr, "ghost-apicu: ", log.LstdFlags)
	if err := run(*path, lg); err != nil {
		lg.Fatal(err)
	}
}

func load(path string) (config, error) {
	var c config
	raw, err := os.ReadFile(path) // #nosec G304 -- file named by the operator on the command line or in the configuration
	if err != nil {
		return c, err
	}
	if err := json.Unmarshal(raw, &c); err != nil {
		return c, err
	}
	switch {
	case c.Agent == "" || c.Upstream == "" || c.StateDir == "" || c.TrustedKeys == "":
		return c, errors.New("agent, upstream, state_dir and trusted_keys are required")
	case c.SaaS != "" && !strings.HasPrefix(c.SaaS, "https://"):
		return c, errors.New("the SaaS address must be https")
	}
	if c.SyncSeconds <= 0 {
		c.SyncSeconds = 30
	}
	return c, nil
}

func run(path string, lg *log.Logger) error {
	c, err := load(path)
	if err != nil {
		return err
	}
	pem, err := os.ReadFile(c.TrustedKeys)
	if err != nil {
		return err
	}
	keys, err := audit.ParsePublicKeysPEM(pem)
	if err != nil || len(keys) == 0 {
		return fmt.Errorf("trusted_keys: no Ed25519 public key: %v", err)
	}
	var trusted []ed25519.PublicKey
	trusted = append(trusted, keys...)
	token := ""
	if c.TokenFile != "" {
		b, err := os.ReadFile(c.TokenFile)
		if err != nil {
			return err
		}
		// Every white space is dropped, inside too: a token pasted from a
		// browser often carries a line break where it wrapped (lab C20).
		token = strings.Join(strings.Fields(string(b)), "")
		if err := checkToken(token); err != nil {
			return fmt.Errorf("token_file %s : %w", c.TokenFile, err)
		}
	}
	if err := os.MkdirAll(c.StateDir, 0o700); err != nil {
		return err
	}
	up, err := url.Parse(c.Upstream)
	if err != nil {
		return err
	}
	var tp []netip.Prefix
	for _, s := range c.TrustedProxies {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return fmt.Errorf("trusted_proxies: %q", s)
		}
		tp = append(tp, p)
	}
	client := &http.Client{Timeout: 20 * time.Second}
	if c.SaaSCA != "" {
		ca, err := os.ReadFile(c.SaaSCA)
		if err != nil {
			return err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(ca) {
			return errors.New("saas_ca: no certificate")
		}
		client.Transport = &http.Transport{TLSClientConfig: pqtls.Prefer(&tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12})}
	}
	q := apicu.NewQueue(20000)
	bans := apicu.NewBans(100000)
	chain := apicu.NewChain(nil, nil, q)
	chain.Escalate = &apicu.Escalation{Threshold: 20, Window: 10 * time.Minute, BanFor: time.Hour, Bans: bans}
	ag := &apicu.Agent{ID: c.Agent, SaaS: c.SaaS, Token: token, Trusted: trusted, StateDir: c.StateDir, Chain: chain, Bans: bans,
		Queue: q, Client: client, Log: lg, ServesTLS: c.Cert != "" || c.ACME != nil}
	if c.HostFirewall {
		ag.ApplyFirewall = func(h apicu.HostFirewall) (*apicu.Pending, error) {
			// Kept only if the agent can still reach the SaaS within 2 minutes.
			return apicu.ApplyWithRollback(h, 2*time.Minute, apicu.HostFirewall.Apply, apicu.RemoveHostFirewall)
		}
	}
	if c.Gateway {
		ag.ApplyGateway = func(g apicu.Gateway) (*apicu.Pending, error) {
			// Kept only if the agent can still reach the SaaS within 2 minutes.
			return apicu.ApplyGatewayWithRollback(g, 2*time.Minute, apicu.Gateway.Apply, apicu.RemoveGateway)
		}
	}
	if c.DNSListen != "" {
		var blocked map[string]bool
		if c.DNSBlocklist != "" {
			raw, err := os.ReadFile(c.DNSBlocklist)
			if err != nil {
				return err
			}
			blocked = apicu.ParseBlocklist(string(raw))
		}
		pc, err := net.ListenPacket("udp", c.DNSListen)
		if err != nil {
			return err
		}
		px := &apicu.DNSProxy{Filter: &apicu.DNSFilter{Blocked: blocked}, Upstream: c.DNSUpstream, Sink: q}
		go func() { lg.Print(px.Serve(context.Background(), pc)) }()
		lg.Printf("filtre DNS : %s → %s (%d domaines bloqués)", c.DNSListen, c.DNSUpstream, len(blocked))
	}
	if !ag.LoadCached() {
		b, err := apicu.Build(apicu.DefaultPolicy(c.Agent, c.Cert != "" || c.ACME != nil), bans)
		if err != nil {
			return err
		}
		chain.Swap(b.Layers, b.Conf)
		lg.Print("no policy received yet: built-in protective policy in force")
	}
	px, err := apicu.NewProxy(apicu.ProxyConfig{Upstream: up, MaxBody: c.MaxBody, TrustedProxies: tp, ErrorLog: lg}, chain)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	var servers []*http.Server
	errc := make(chan error, 2)
	if c.Cert != "" || c.ACME != nil {
		s := apicu.HardenedServer(c.ListenHTTPS, px, lg)
		var redirect http.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://"+r.Host+r.URL.RequestURI(), http.StatusMovedPermanently) // #nosec G710 -- r.Host is checked against the agent's own names by onlyOwnHosts
		})
		var ownHosts []string
		if c.ACME != nil {
			m, err := trust.ACMEManager(*c.ACME)
			if err != nil {
				return err
			}
			s.TLSConfig = trust.ACMETLS(apicu.ServerTLS(nil), m)
			redirect = trust.ACMEHTTP(m) // http-01 challenge, then redirect to HTTPS
			ownHosts = c.ACME.Hosts
			lg.Printf("certificats ACME automatiques pour %s (renouvellement %d jours avant échéance)", strings.Join(c.ACME.Hosts, ", "), c.ACME.RenewDays)
		} else {
			cert, err := tls.LoadX509KeyPair(c.Cert, c.Key)
			if err != nil {
				return err
			}
			s.TLSConfig = apicu.ServerTLS([]tls.Certificate{cert})
			if ownHosts, err = certHosts(cert); err != nil {
				return err
			}
		}
		// The HTTP to HTTPS redirect, and the ACME handler's own, rebuild the
		// URL from the Host header the visitor sends: only the names the
		// agent serves are redirected, so a link on the client's domain can
		// never send a visitor to another site (open redirect).
		redirect = onlyOwnHosts(ownHosts, redirect)
		servers = append(servers, s)
		go func() { errc <- s.ListenAndServeTLS("", "") }()
		if c.ListenHTTP != "" {
			r := apicu.HardenedServer(c.ListenHTTP, redirect, lg)
			servers = append(servers, r)
			go func() { errc <- r.ListenAndServe() }()
		}
	} else {
		s := apicu.HardenedServer(c.ListenHTTP, px, lg)
		servers = append(servers, s)
		go func() { errc <- s.ListenAndServe() }()
	}
	if c.SaaS != "" {
		go ag.Run(ctx, time.Duration(c.SyncSeconds)*time.Second, 5*time.Second)
	}
	select {
	case <-ctx.Done():
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	}
	sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, s := range servers {
		_ = s.Shutdown(sctx)
	}
	return ag.Ship(sctx)
}

// checkToken refuses, at start, a token that cannot be sent in an HTTP
// header, instead of failing every 10 seconds at each synchronisation.
func checkToken(t string) error {
	if t == "" {
		return errors.New("jeton vide : coller le jeton affiché par la console à la création de l'agent")
	}
	for _, r := range t {
		if r < 0x21 || r > 0x7e {
			return fmt.Errorf("le jeton contient un caractère invalide (%U) : le recopier depuis la console, sur une seule ligne", r)
		}
	}
	return nil
}

// certHosts lists the names and addresses a certificate is valid for.
func certHosts(cert tls.Certificate) ([]string, error) {
	if len(cert.Certificate) == 0 {
		return nil, errors.New("certificate: empty chain")
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return nil, err
	}
	out := append([]string(nil), leaf.DNSNames...)
	for _, ip := range leaf.IPAddresses {
		out = append(out, ip.String())
	}
	return out, nil
}

// onlyOwnHosts passes a request to next only when its Host (without port)
// is one of hosts; any other gets 421 Misdirected Request.
func onlyOwnHosts(hosts []string, next http.Handler) http.Handler {
	own := map[string]bool{}
	for _, h := range hosts {
		own[strings.ToLower(strings.TrimSuffix(h, "."))] = true
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := r.Host
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		host = strings.ToLower(strings.TrimSuffix(strings.Trim(host, "[]"), "."))
		if !own[host] {
			http.Error(w, "hôte inconnu", http.StatusMisdirectedRequest)
			return
		}
		next.ServeHTTP(w, r)
	})
}
