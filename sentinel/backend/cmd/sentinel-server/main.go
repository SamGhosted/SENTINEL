// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Command sentinel-server runs the SENTINEL backend HTTP services.
//
// Configuration (environment, never in Git — see .env.example):
//
//	SENTINEL_ADDR            listen address (default 127.0.0.1:8080)
//	SENTINEL_DATABASE_URL    PostgreSQL URL (empty: in-memory, development only)
//	SENTINEL_SIGNER_SOCKET   Unix socket of the isolated issuer signer
//	SENTINEL_ISSUER_CERT     issuer certificate file (from the key ceremony)
//	SENTINEL_CAP_FEEDS       "CC|lang|url;CC|lang|url" official CAP feeds
//	SENTINEL_CAP_INTERVAL    poll interval (default 2m)
//	SENTINEL_CAP_AUTHORITY_CERTS "url|cert.pem;…" pinned authority certificates
//	                         (XML-DSig of the feeds; public, optional)
//	SENTINEL_EYE_SOURCES     EYE providers: "usgs,gdacs,firms,simulated"; empty: the
//	                         public sources without any key ("usgs,gdacs", plus
//	                         "firms" when NASA_FIRMS_MAP_KEY is set); "none": EYE off
//	SENTINEL_EYE_SIM_CENTER  "lat,lon" for the simulated provider
//	SENTINEL_EYE_FIRMS_BBOX  "west,south,east,north" for NASA FIRMS
//	NASA_FIRMS_MAP_KEY       NASA FIRMS key (secret, optional)
//	SENTINEL_MODELS_DIR      on-device AI models, one file per SHA-256 (optional)
//	SENTINEL_EYE_ADVANCED    globe view mode: "off", "simulated", "live"; empty:
//	                         "live" when a real source is configured, else "simulated"
package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/SamGhosted/SENTINEL/sentinel/backend/internal/alert"
	"github.com/SamGhosted/SENTINEL/sentinel/backend/internal/api"
	"github.com/SamGhosted/SENTINEL/sentinel/backend/internal/authority"
	"github.com/SamGhosted/SENTINEL/sentinel/backend/internal/eye"
	"github.com/SamGhosted/SENTINEL/sentinel/backend/internal/ingest"
	"github.com/SamGhosted/SENTINEL/sentinel/backend/internal/signer"
	"github.com/SamGhosted/SENTINEL/sentinel/backend/internal/store"
	"github.com/SamGhosted/SENTINEL/sentinel/backend/internal/version"
)

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var st store.Store
	if url := os.Getenv("SENTINEL_DATABASE_URL"); url != "" {
		pg, err := store.OpenPostgres(ctx, url)
		if err != nil {
			log.Fatalf("database: %v", err)
		}
		defer pg.Close()
		st = pg
	} else {
		log.Print("WARNING: no SENTINEL_DATABASE_URL, using in-memory storage (development only)")
		st = store.NewMemory()
	}
	srv := &api.Server{Store: st, Now: time.Now, Eye: eyeFromEnv(), EyeView: os.Getenv("SENTINEL_EYE_ADVANCED"),
		ModelsDir: os.Getenv("SENTINEL_MODELS_DIR")}
	if srv.Eye != nil {
		go eyeLoop(ctx, srv.Eye)
	}

	go purgeLoop(ctx, st)
	if feeds := parseFeeds(os.Getenv("SENTINEL_CAP_FEEDS")); len(feeds) > 0 {
		go ingestLoop(ctx, st, feeds)
	}

	httpSrv := &http.Server{
		Addr:              env("SENTINEL_ADDR", "127.0.0.1:8080"),
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
		// No access log: IP addresses are not recorded (data minimization).
	}
	go func() {
		<-ctx.Done()
		sh, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(sh)
	}()
	log.Printf("sentinel-server %s listening on %s", version.Version, httpSrv.Addr)
	if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
}

func purgeLoop(ctx context.Context, st store.Store) {
	t := time.NewTicker(5 * time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			_, _ = st.RelayPurge(ctx, now)
			_, _ = st.PurgeAlerts(ctx, now)
		}
	}
}

func parseFeeds(s string) []ingest.Feed {
	var out []ingest.Feed
	for _, f := range strings.Split(s, ";") {
		p := strings.Split(strings.TrimSpace(f), "|")
		if len(p) == 3 && alert.IsCountryCode(p[0]) && strings.HasPrefix(p[2], "https://") {
			out = append(out, ingest.Feed{Country: p[0], Lang: p[1], URL: p[2]})
		}
	}
	return out
}

func ingestLoop(ctx context.Context, st store.Store, feeds []ingest.Feed) {
	certRaw, err := os.ReadFile(os.Getenv("SENTINEL_ISSUER_CERT"))
	if err != nil {
		log.Printf("ingest disabled: issuer certificate: %v", err)
		return
	}
	cert, err := alert.ParseCert(certRaw)
	if err != nil {
		log.Printf("ingest disabled: %v", err)
		return
	}
	in := &ingest.Ingestor{
		Store:  st,
		Cert:   cert,
		Signer: &signer.Client{Path: env("SENTINEL_SIGNER_SOCKET", "/run/sentinel/signer.sock")},
		Client: &http.Client{Timeout: 20 * time.Second},
		Now:    time.Now,
	}
	if spec := os.Getenv("SENTINEL_CAP_AUTHORITY_CERTS"); spec != "" {
		pinned, err := authority.LoadPinned(spec)
		if err != nil {
			log.Printf("ingest disabled: authority certificates: %v", err)
			return
		}
		in.Authority = authority.New(pinned, time.Now)
	}
	every, err := time.ParseDuration(env("SENTINEL_CAP_INTERVAL", "2m"))
	if err != nil || every < 30*time.Second {
		every = 2 * time.Minute
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		for _, f := range feeds {
			if r, err := in.Poll(ctx, f); err != nil {
				log.Printf("ingest %s: %v", f.Country, err)
			} else if r.Refused > 0 {
				log.Printf("ingest %s: %d refused", f.Country, r.Refused)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func eyeFromEnv() *eye.Aggregator {
	client := &http.Client{Timeout: 20 * time.Second}
	var ps []eye.Provider
	sources := strings.TrimSpace(os.Getenv("SENTINEL_EYE_SOURCES"))
	switch sources {
	case "none", "off":
		return nil
	case "":
		// Real public events by default, without any key (audit AUD-07).
		sources = "usgs,gdacs"
		if os.Getenv("NASA_FIRMS_MAP_KEY") != "" {
			sources += ",firms"
		}
	}
	for _, name := range strings.Split(sources, ",") {
		switch strings.TrimSpace(name) {
		case "usgs":
			ps = append(ps, &eye.USGS{Client: client})
		case "gdacs":
			ps = append(ps, &eye.GDACS{Client: client})
		case "firms":
			ps = append(ps, &eye.FIRMS{Client: client, Key: os.Getenv("NASA_FIRMS_MAP_KEY"), BBox: env("SENTINEL_EYE_FIRMS_BBOX", "-5.5,41,10,51.5")})
		case "simulated":
			lat, lon := 48.8566, 2.3522
			if c := strings.Split(os.Getenv("SENTINEL_EYE_SIM_CENTER"), ","); len(c) == 2 {
				if a, err := strconv.ParseFloat(c[0], 64); err == nil {
					lat = a
				}
				if b, err := strconv.ParseFloat(c[1], 64); err == nil {
					lon = b
				}
			}
			ps = append(ps, &eye.Simulated{Lat: lat, Lon: lon})
		}
	}
	if len(ps) == 0 {
		return nil
	}
	return &eye.Aggregator{Providers: ps}
}

func eyeLoop(ctx context.Context, a *eye.Aggregator) {
	t := time.NewTicker(10 * time.Minute)
	defer t.Stop()
	for {
		a.Refresh(ctx, time.Now())
		for name, e := range a.Status() {
			log.Printf("eye %s: %s", name, e)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
