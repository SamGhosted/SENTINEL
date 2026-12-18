// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Command ghost-apicu-hub is the SaaS side of GHOST Apicu (docs/ghost/APICU.md).
//
//	ghost-apicu-hub keygen    -out KEY                       policy signing key (public key: KEY.pub.pem)
//	ghost-apicu-hub agent-add -dir DIR -id AGENT             register an agent, print its token once
//	ghost-apicu-hub sign      -dir DIR -key KEY -in POLICY.json   sign and publish a policy
//	ghost-apicu-hub token     -key KEY -sub USER -host SITE -paths /admin[,..] -ttl 8h   layer-8 access token (after MFA)
//	ghost-apicu-hub serve     -dir DIR -addr :8443 -cert C -key K
package main

import (
	"crypto/ed25519"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/apicu"
	"github.com/SamGhosted/SENTINEL/ghost/internal/app"
	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: ghost-apicu-hub keygen|agent-add|sign|token|serve ...")
		return 2
	}
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", "", "hub data directory")
	out := fs.String("out", "", "output file")
	keyPath := fs.String("key", "", "signing key file (Ed25519)")
	id := fs.String("id", "", "agent id")
	in := fs.String("in", "", "policy JSON")
	sub := fs.String("sub", "", "user (token subject)")
	host := fs.String("host", "", "protected site")
	paths := fs.String("paths", "", "protected path prefixes granted, comma-separated")
	ttl := fs.Duration("ttl", 8*time.Hour, "token lifetime (at most 12h)")
	mfa := fs.Bool("mfa-done", false, "confirm the user passed multi-factor authentication (required for a token)")
	addr := fs.String("addr", ":8443", "listen address")
	cert := fs.String("cert", "", "TLS certificate")
	tlsKey := fs.String("tls-key", "", "TLS key")
	if fs.Parse(args[1:]) != nil {
		return 2
	}
	fail := func(err error) int { fmt.Fprintln(stderr, "error:", err); return 1 }
	switch args[0] {
	case "keygen":
		if *out == "" {
			return fail(errors.New("-out required"))
		}
		priv, _, err := app.LoadOrCreateKey(*out)
		if err != nil {
			return fail(err)
		}
		pem, _ := audit.MarshalPublicKeyPEM(priv.Public().(ed25519.PublicKey))
		if err := os.WriteFile(*out+".pub.pem", pem, 0o644); err != nil { // #nosec G306 G703 -- public key, installed on agents
			return fail(err)
		}
		fmt.Fprintf(stdout, "clé %s ; clé publique à installer sur les agents : %s.pub.pem\n", apicu.KeyID(priv.Public().(ed25519.PublicKey)), *out)
		return 0
	case "agent-add":
		tok, err := (&apicu.Hub{Dir: *dir}).NewAgentToken(*id)
		if err != nil {
			return fail(err)
		}
		fmt.Fprintln(stdout, tok)
		fmt.Fprintln(stderr, "jeton affiché une seule fois : à déposer dans le token_file de l'agent (mode 0600)")
		return 0
	case "sign":
		priv, _, err := app.LoadOrCreateKey(*keyPath)
		if err != nil {
			return fail(err)
		}
		raw, err := os.ReadFile(*in) // #nosec G703 -- file named by the operator on the command line or in the configuration
		if err != nil {
			return fail(err)
		}
		var p apicu.Policy
		if err := json.Unmarshal(raw, &p); err != nil {
			return fail(err)
		}
		if _, err := apicu.Build(p, apicu.NewBans(1)); err != nil { // refuse to publish what agents would refuse
			return fail(fmt.Errorf("policy does not compile: %w", err))
		}
		if p.IssuedAt.IsZero() {
			p.IssuedAt = time.Now().UTC()
		}
		signed, err := apicu.SignPolicy(p, priv)
		if err != nil {
			return fail(err)
		}
		dst := filepath.Join(*dir, "policies", p.Agent+".signed.json")
		if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil { // #nosec G703 -- file named by the operator on the command line or in the configuration
			return fail(err)
		}
		if err := os.WriteFile(dst+".tmp", signed, 0o600); err != nil { // #nosec G703 -- file named by the operator on the command line or in the configuration
			return fail(err)
		}
		if err := os.Rename(dst+".tmp", dst); err != nil { // #nosec G703 -- file named by the operator on the command line or in the configuration
			return fail(err)
		}
		fmt.Fprintf(stdout, "politique %d publiée pour %s\n", p.Version, p.Agent)
		return 0
	case "token":
		if !*mfa {
			return fail(errors.New("a layer-8 token is issued only after multi-factor authentication: -mfa-done"))
		}
		priv, _, err := app.LoadOrCreateKey(*keyPath)
		if err != nil {
			return fail(err)
		}
		now := time.Now()
		t, err := apicu.SignToken(apicu.AccessToken{Subject: *sub, Host: *host, Paths: strings.Split(*paths, ","),
			IssuedAt: now.Unix(), Expires: now.Add(*ttl).Unix(), MFA: true}, priv)
		if err != nil {
			return fail(err)
		}
		fmt.Fprintln(stdout, t)
		return 0
	case "serve":
		if *cert == "" || *tlsKey == "" {
			return fail(errors.New("the hub serves HTTPS only: -cert and -tls-key"))
		}
		c, err := tls.LoadX509KeyPair(*cert, *tlsKey)
		if err != nil {
			return fail(err)
		}
		s := apicu.HardenedServer(*addr, &apicu.Hub{Dir: *dir}, nil)
		s.TLSConfig = apicu.ServerTLS([]tls.Certificate{c})
		return fail(s.ListenAndServeTLS("", ""))
	}
	fmt.Fprintln(stderr, "usage: ghost-apicu-hub keygen|agent-add|sign|token|serve ...")
	return 2
}
