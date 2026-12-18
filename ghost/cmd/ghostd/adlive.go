// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package main

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/idacquire/adlive"
	"github.com/SamGhosted/SENTINEL/ghost/internal/vault"
)

// cmdADLive reads an Active Directory domain live, read-only, over LDAPS,
// with a credential from the vault whose scope covers the domain controller
// (B44). The reading is journaled before the connection (fail closed) and
// its outcome after; the password never leaves the vault except over TLS.
//
//	ghostd adlive -data /var/lib/ghost -credential ad-ro -addr dc1.lab.local:636 -base DC=lab,DC=local
func cmdADLive(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := newFlags("adlive", stderr)
	data := fs.String("data", "/var/lib/ghost", "data directory (holds vault.json and the journal)")
	cred := fs.String("credential", "", "vault credential `id` (read-only domain account; its scope must cover the controller)")
	addr := fs.String("addr", "", "domain controller `host:636` (LDAPS only)")
	name := fs.String("server-name", "", "name checked in the controller's certificate (default: host of -addr)")
	base := fs.String("base", "", "base `DN`, e.g. DC=lab,DC=local")
	format := fs.String("format", "inventory", "output: inventory (ghost.idacquire.ad.v1) or graph (idgraph export)")
	out := fs.String("out", "", "write to this `file` (created, mode 0600); default standard output")
	operator := fs.String("operator", envOr("GHOST_OPERATOR", "ghost-adlive"), "who runs the reading (journal)")
	key := fs.String("key", envOr("GHOST_SIGNING_KEY_FILE", ""), "journal signing key `file`")
	if fs.Parse(args) != nil || fs.NArg() != 0 || *cred == "" || *addr == "" || *base == "" ||
		(*format != "inventory" && *format != "graph") {
		fmt.Fprintln(stderr, "usage: ghostd adlive -credential ID -addr host:636 -base DN [-server-name N] [-format inventory|graph] [-out FILE]")
		return exitUsage
	}
	host, _, err := net.SplitHostPort(*addr)
	if err != nil {
		return fail(stderr, fmt.Errorf("adlive: -addr must be host:port: %w", err))
	}
	if *name == "" {
		*name = host
	}
	pass := os.Getenv("GHOST_VAULT_PASSPHRASE")
	if pass == "" {
		fmt.Fprintln(stderr, "set GHOST_VAULT_PASSPHRASE (the vault passphrase)")
		return exitUsage
	}
	v, err := vault.Open(*data+"/vault.json", pass)
	if err != nil {
		return fail(stderr, err)
	}
	e, err := v.Get(*cred)
	if err != nil {
		return fail(stderr, err)
	}
	if e.Secret == nil || e.Secret.Username == "" || e.Secret.Password == "" {
		return fail(stderr, errors.New("adlive: the credential needs a username and a password"))
	}
	if !scopeCovers(e.Scope, host) {
		return fail(stderr, fmt.Errorf("adlive: %s is outside the scope of credential %s: nothing read", host, *cred))
	}
	var roots *x509.CertPool
	if e.Secret.CACert != "" {
		roots = x509.NewCertPool()
		if !roots.AppendCertsFromPEM([]byte(e.Secret.CACert)) {
			return fail(stderr, errors.New("adlive: the credential's authority is not a usable PEM certificate (a malformed certificate, such as one with a negative serial number, is refused)"))
		}
	}
	led, _, err := openHostAuditLedger(*data, *key, false)
	if err != nil {
		return fail(stderr, fmt.Errorf("journal unavailable, nothing read: %w", err))
	}
	defer led.Close()
	if _, err := led.Append(ctx, audit.Event{Time: time.Now().UTC(), Actor: *operator, Kind: "adlive.start",
		Data: map[string]string{"host": host, "base": *base, "credential": *cred}}); err != nil {
		return fail(stderr, fmt.Errorf("journal unavailable, nothing read: %w", err))
	}
	var d net.Dialer
	src := adlive.Source{Addr: *addr, ServerName: *name, RootCAs: roots, Dial: d.DialContext,
		BindDN: e.Secret.Username, Password: e.Secret.Password, BaseDN: *base}
	var b []byte
	if *format == "inventory" {
		b, err = src.Inventory(ctx)
	} else {
		exp, cerr := src.Collect(ctx)
		if err = cerr; err == nil {
			b, err = json.MarshalIndent(exp, "", "  ")
		}
	}
	done := map[string]string{"host": host, "result": "ok"}
	if err != nil {
		done["result"], done["error"] = "failed", truncateErr(err)
	}
	if _, jerr := led.Append(ctx, audit.Event{Time: time.Now().UTC(), Actor: *operator, Kind: "adlive.done", Data: done}); jerr != nil && err == nil {
		err = fmt.Errorf("outcome not journaled: %w", jerr)
	}
	if err != nil {
		return fail(stderr, err)
	}
	if err := emit(*out, b, stdout); err != nil {
		return fail(stderr, err)
	}
	return exitOK
}

// scopeCovers reports whether host is named in scope, or is an address
// inside one of its prefixes. A name is never resolved to widen the scope.
func scopeCovers(scope []string, host string) bool {
	a, aerr := netip.ParseAddr(host)
	for _, s := range scope {
		s = strings.TrimSpace(s)
		if strings.EqualFold(s, host) {
			return true
		}
		if aerr != nil {
			continue
		}
		if p, err := netip.ParsePrefix(s); err == nil && p.Contains(a.Unmap()) {
			return true
		}
		if b, err := netip.ParseAddr(s); err == nil && b.Unmap() == a.Unmap() {
			return true
		}
	}
	return false
}

func truncateErr(err error) string {
	s := err.Error()
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}
