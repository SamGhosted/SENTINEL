// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Command sentinel-signer holds an issuer signing key in a separate process
// and signs alerts only after re-validating them (package signer).
//
//	SENTINEL_ISSUER_KEY      key file (hex seed, mode 0600), never in Git
//	SENTINEL_ISSUER_CERT     issuer certificate from the key ceremony
//	SENTINEL_SIGNER_SOCKET   Unix socket path (created with mode 0600)
//	SENTINEL_SIGNER_RATE     max signatures per minute (default 60)
package main

import (
	"log"
	"net"
	"os"
	"strconv"
	"time"

	"github.com/SamGhosted/SENTINEL/sentinel/backend/internal/alert"
	"github.com/SamGhosted/SENTINEL/sentinel/backend/internal/signer"
)

func main() {
	key, err := signer.LoadKeyFile(os.Getenv("SENTINEL_ISSUER_KEY"))
	if err != nil {
		log.Fatalf("key: %v", err)
	}
	raw, err := os.ReadFile(os.Getenv("SENTINEL_ISSUER_CERT"))
	if err != nil {
		log.Fatalf("cert: %v", err)
	}
	cert, err := alert.ParseCert(raw)
	if err != nil {
		log.Fatalf("cert: %v", err)
	}
	rate, err := strconv.Atoi(os.Getenv("SENTINEL_SIGNER_RATE"))
	if err != nil || rate <= 0 {
		rate = 60
	}
	path := os.Getenv("SENTINEL_SIGNER_SOCKET")
	if path == "" {
		log.Fatal("SENTINEL_SIGNER_SOCKET is required")
	}
	_ = os.Remove(path)
	old := syscallUmask(0o177)
	l, err := net.Listen("unix", path)
	syscallUmask(old)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("sentinel-signer: issuer %s ready", cert.Body.IssuerID)
	log.Fatal(signer.Serve(l, key, &signer.Policy{Cert: cert, MaxPerMinute: rate, Now: time.Now}))
}
