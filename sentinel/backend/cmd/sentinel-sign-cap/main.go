// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Command sentinel-sign-cap converts one CAP file and signs it (development
// and interoperability tests only; production uses the isolated signer).
//
//	sentinel-sign-cap -cap alert.xml -cert issuer.cert -key issuer.key -country FR -lang fr -now UNIX -out alert.sal
package main

import (
	"flag"
	"log"
	"os"
	"time"

	"github.com/SamGhosted/SENTINEL/sentinel/backend/internal/alert"
	"github.com/SamGhosted/SENTINEL/sentinel/backend/internal/signer"
)

func main() {
	capPath := flag.String("cap", "", "CAP 1.2 XML file")
	certPath := flag.String("cert", "", "issuer certificate (SIC1)")
	keyPath := flag.String("key", "", "issuer key file (hex seed, 0600)")
	country := flag.String("country", "", "country")
	lang := flag.String("lang", "fr", "preferred language")
	now := flag.Int64("now", time.Now().Unix(), "current time (Unix)")
	out := flag.String("out", "", "output envelope")
	flag.Parse()
	doc, err := os.ReadFile(*capPath)
	if err != nil {
		log.Fatal(err)
	}
	raw, err := os.ReadFile(*certPath)
	if err != nil {
		log.Fatal(err)
	}
	cert, err := alert.ParseCert(raw)
	if err != nil {
		log.Fatal(err)
	}
	key, err := signer.LoadKeyFile(*keyPath)
	if err != nil {
		log.Fatal(err)
	}
	a, err := alert.FromCAP(doc, *country, *lang)
	if err != nil {
		log.Fatal(err)
	}
	env, err := alert.Envelope(cert, signer.Local{Key: key}, a, uint64(*now), true)
	if err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile(*out, env, 0o644); err != nil {
		log.Fatal(err)
	}
}
