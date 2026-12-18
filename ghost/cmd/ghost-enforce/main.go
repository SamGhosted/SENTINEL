// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Command ghost-enforce is the enforcement bridge installed on the client's
// side (docs/ghost/BLUE-WAF.md): GHOST's "api" response executor sends it
// address-block orders, which it applies on Cloudflare or on a deny list
// read by Nginx or ModSecurity/Coraza, and lifts at their term.
//
// Configuration (environment; secrets never on the command line):
//
//	GHOST_ENFORCE_LISTEN      address, e.g. 0.0.0.0:8443
//	GHOST_ENFORCE_TLS_CERT    server certificate (PEM) — TLS is required
//	GHOST_ENFORCE_TLS_KEY     its key (PEM)
//	GHOST_ENFORCE_TOKEN       bearer token GHOST sends (same value as GHOST's
//	                          GHOST_BLUE_ENFORCE_TOKEN_ADDRESS_BLOCK), ≥ 32 chars
//	GHOST_ENFORCE_STATE       state file (orders in force), e.g. /var/lib/ghost-enforce/state.json
//	GHOST_ENFORCE_PROTECTED   addresses or ranges never blocked, comma-separated
//	GHOST_ENFORCE_BACKEND     cloudflare | nftables | nginx | plain | opnsense | pfsense | fortigate | mikrotik
//	  cloudflare: GHOST_ENFORCE_CF_ZONE, GHOST_ENFORCE_CF_TOKEN
//	  nftables: GHOST_ENFORCE_NFT_TABLE (optional, default ghost_enforce;
//	            Linux, CAP_NET_ADMIN)
//	  nginx|plain: GHOST_ENFORCE_DENYLIST (file), GHOST_ENFORCE_RELOAD
//	               (optional command, words separated by spaces, no shell)
//	  firewalls (A3): GHOST_ENFORCE_FW_URL (https://device[:port]),
//	            GHOST_ENFORCE_FW_LIST (the alias, group or address list
//	            dedicated to GHOST), GHOST_ENFORCE_FW_CA (optional: the
//	            device's authority), and the credentials:
//	    opnsense:  GHOST_ENFORCE_OPNSENSE_KEY, GHOST_ENFORCE_OPNSENSE_SECRET
//	    pfsense:   GHOST_ENFORCE_PFSENSE_KEY (pfSense-pkg-RESTAPI v2)
//	    fortigate: GHOST_ENFORCE_FORTIGATE_TOKEN, GHOST_ENFORCE_FORTIGATE_VDOM (optional)
//	    mikrotik:  GHOST_ENFORCE_MIKROTIK_USER, GHOST_ENFORCE_MIKROTIK_PASSWORD
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"github.com/SamGhosted/SENTINEL/ghost/internal/pqtls"
	"log"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/enforce"
)

func main() {
	if err := run(); err != nil {
		log.Printf("ghost-enforce: %v", err)
		os.Exit(1)
	}
}

func backend() (enforce.Backend, error) {
	switch b := os.Getenv("GHOST_ENFORCE_BACKEND"); b {
	case "cloudflare":
		return enforce.NewCloudflare(os.Getenv("GHOST_ENFORCE_CF_ZONE"), os.Getenv("GHOST_ENFORCE_CF_TOKEN"))
	case "nftables":
		// The kernel firewall of this machine, in GHOST's own table (Linux,
		// CAP_NET_ADMIN); every block and lift is read back from the kernel.
		return enforce.NewNFTables(os.Getenv("GHOST_ENFORCE_NFT_TABLE"))
	case "nginx", "plain":
		var reload []string
		if r := strings.TrimSpace(os.Getenv("GHOST_ENFORCE_RELOAD")); r != "" {
			reload = strings.Fields(r)
		}
		return enforce.NewDenyList(os.Getenv("GHOST_ENFORCE_DENYLIST"), b, reload)
	case "opnsense", "pfsense", "fortigate", "mikrotik":
		c := enforce.APIConfig{Base: os.Getenv("GHOST_ENFORCE_FW_URL"), List: os.Getenv("GHOST_ENFORCE_FW_LIST"), CAFile: os.Getenv("GHOST_ENFORCE_FW_CA")}
		var be enforce.Backend
		var err error
		switch b {
		case "opnsense":
			be, err = enforce.NewOPNsense(c, os.Getenv("GHOST_ENFORCE_OPNSENSE_KEY"), os.Getenv("GHOST_ENFORCE_OPNSENSE_SECRET"))
		case "pfsense":
			be, err = enforce.NewPfSense(c, os.Getenv("GHOST_ENFORCE_PFSENSE_KEY"))
		case "fortigate":
			be, err = enforce.NewFortigate(c, os.Getenv("GHOST_ENFORCE_FORTIGATE_TOKEN"), os.Getenv("GHOST_ENFORCE_FORTIGATE_VDOM"))
		default:
			be, err = enforce.NewMikroTik(c, os.Getenv("GHOST_ENFORCE_MIKROTIK_USER"), os.Getenv("GHOST_ENFORCE_MIKROTIK_PASSWORD"))
		}
		if err != nil {
			return nil, err
		}
		// The dedicated list must be readable with these credentials before
		// the bridge accepts any order (a documentation address is looked up).
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if _, err := be.(enforce.Verifier).Holds(ctx, netip.MustParseAddr("192.0.2.1")); err != nil {
			return nil, fmt.Errorf("%s: the dedicated list cannot be read: %w", b, err)
		}
		return be, nil
	default:
		return nil, fmt.Errorf("GHOST_ENFORCE_BACKEND must be cloudflare, nftables, nginx, plain, opnsense, pfsense, fortigate or mikrotik (got %q)", b)
	}
}

func run() error {
	be, err := backend()
	if err != nil {
		return err
	}
	var protected []netip.Prefix
	for _, s := range strings.Split(os.Getenv("GHOST_ENFORCE_PROTECTED"), ",") {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if !strings.Contains(s, "/") {
			a, err := netip.ParseAddr(s)
			if err != nil {
				return fmt.Errorf("GHOST_ENFORCE_PROTECTED: %q", s)
			}
			s = netip.PrefixFrom(a, a.BitLen()).String()
		}
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return fmt.Errorf("GHOST_ENFORCE_PROTECTED: %q", s)
		}
		protected = append(protected, p.Masked())
	}
	state := os.Getenv("GHOST_ENFORCE_STATE")
	if state == "" {
		return errors.New("GHOST_ENFORCE_STATE is required")
	}
	if err := enforce.StateDir(state); err != nil {
		return err
	}
	b, err := enforce.New(enforce.Config{Token: os.Getenv("GHOST_ENFORCE_TOKEN"), Backend: be, StateFile: state,
		Protected: protected, Log: log.Printf})
	if err != nil {
		return err
	}
	cert, key := os.Getenv("GHOST_ENFORCE_TLS_CERT"), os.Getenv("GHOST_ENFORCE_TLS_KEY")
	if cert == "" || key == "" {
		return errors.New("GHOST_ENFORCE_TLS_CERT and GHOST_ENFORCE_TLS_KEY are required: the bridge only speaks TLS")
	}
	addr := os.Getenv("GHOST_ENFORCE_LISTEN")
	if addr == "" {
		addr = "0.0.0.0:8443"
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go b.Run(ctx, 30*time.Second)
	srv := &http.Server{Addr: addr, Handler: b, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second,
		WriteTimeout: 60 * time.Second, TLSConfig: pqtls.Prefer(&tls.Config{MinVersion: tls.VersionTLS12})}
	go func() { <-ctx.Done(); _ = srv.Shutdown(context.Background()) }()
	log.Printf("ghost-enforce: %s backend, listening on %s (TLS)", be.Name(), addr) // #nosec G706 -- backend name and address from the configuration, not from a request
	if err := srv.ListenAndServeTLS(cert, key); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
