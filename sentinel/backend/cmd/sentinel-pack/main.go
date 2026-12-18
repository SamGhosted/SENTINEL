// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Command sentinel-pack builds and signs a country pack from a directory.
//
//	sentinel-pack -dir DIR -country FR -version N -cert signer.cert -key signer.key -out pack.spk [-publish]
//
// With -publish, chunks and manifest are stored in SENTINEL_DATABASE_URL.
package main

import (
	"context"
	"flag"
	"log"
	"os"
	"time"

	"github.com/SamGhosted/SENTINEL/sentinel/backend/internal/packs"
	"github.com/SamGhosted/SENTINEL/sentinel/backend/internal/signer"
	"github.com/SamGhosted/SENTINEL/sentinel/backend/internal/store"
)

func main() {
	dir := flag.String("dir", "", "pack content directory")
	country := flag.String("country", "", "ISO 3166-1 alpha-2")
	ver := flag.Uint64("version", 0, "strictly increasing version")
	certPath := flag.String("cert", "", "pack signer certificate (SPC1)")
	keyPath := flag.String("key", "", "pack signer key file (hex seed, 0600)")
	out := flag.String("out", "", "output signed manifest")
	publish := flag.Bool("publish", false, "store chunks and manifest in SENTINEL_DATABASE_URL")
	flag.Parse()
	cert, err := os.ReadFile(*certPath)
	if err != nil {
		log.Fatal(err)
	}
	key, err := signer.LoadKeyFile(*keyPath)
	if err != nil {
		log.Fatal(err)
	}
	m, chunks, err := packs.Build(*dir, *country, *ver, uint64(time.Now().Unix()))
	if err != nil {
		log.Fatal(err)
	}
	signed, err := packs.Sign(m, cert, key)
	if err != nil {
		log.Fatal(err)
	}
	if *out != "" {
		if err := os.WriteFile(*out, signed, 0o644); err != nil {
			log.Fatal(err)
		}
	}
	if *publish {
		pg, err := store.OpenPostgres(context.Background(), os.Getenv("SENTINEL_DATABASE_URL"))
		if err != nil {
			log.Fatal(err)
		}
		defer pg.Close()
		if err := packs.Publish(context.Background(), pg, m, signed, chunks); err != nil {
			log.Fatal(err)
		}
	}
	log.Printf("pack %s v%d: %d files, %d chunks", m.Country, m.Version, len(m.Files), len(chunks))
}
