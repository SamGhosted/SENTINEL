// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package console

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/domaincheck"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/notify"
	"github.com/SamGhosted/SENTINEL/ghost/internal/ctl"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/netmap"
	"github.com/SamGhosted/SENTINEL/ghost/internal/surface"
	"github.com/SamGhosted/SENTINEL/ghost/internal/trust"
)

// Internet surface watch (E13), for the assets proven in ghostd only.

type surfaceState struct {
	once  sync.Once
	watch *surface.Watch
	err   error
	// owned overrides the ghostd lookup (tests).
	owned *surface.Owned
}

func (s *Server) surfaceWatch() (*surface.Watch, error) {
	s.surf.once.Do(func() {
		cfg := surface.Config{StatePath: s.w.path("surface.json"), Subdomains: []surface.SubdomainSource{surface.CT{Client: &trust.CTClient{Base: s.cfg.CTBase}}},
			Resolver: net.DefaultResolver, Variants: domaincheck.Variants}
		if k := os.Getenv(surface.EnvHIBPKey); k != "" {
			h, err := surface.NewHIBP(k)
			if err != nil {
				s.surf.err = err
				return
			}
			cfg.Leaks = h
		}
		if s.cfg.Surface != nil {
			cfg = *s.cfg.Surface
		}
		s.surf.watch, s.surf.err = surface.Open(cfg)
	})
	return s.surf.watch, s.surf.err
}

// ownedAssets reads the proven domains and public ranges from ghostd.
func (s *Server) ownedAssets(ctx context.Context) (surface.Owned, error) {
	if s.surf.owned != nil {
		return *s.surf.owned, nil
	}
	if s.cfg.DaemonSock == "" {
		return surface.Owned{}, errors.New("démon GHOST non relié : les preuves de possession ne sont pas lisibles, rien n'est surveillé")
	}
	raw, err := ctl.Call(ctx, s.cfg.DaemonSock, ctl.OpAssetsOwned, "", nil) // a service read: no identity
	if err != nil {
		return surface.Owned{}, err
	}
	var as []ctl.OwnedAsset
	if err := json.Unmarshal(raw, &as); err != nil {
		return surface.Owned{}, err
	}
	var o surface.Owned
	for _, a := range as {
		switch a.Kind {
		case model.AssetDomain, model.AssetWebsite:
			h := strings.TrimPrefix(strings.TrimPrefix(a.Identifier, "https://"), "http://")
			h = strings.SplitN(h, "/", 2)[0]
			if h != "" {
				o.Domains = append(o.Domains, h)
			}
		case model.AssetIPRange, model.AssetHost:
			if p, err := netip.ParsePrefix(a.Identifier); err == nil {
				o.Ranges = append(o.Ranges, p.Masked())
			} else if ip, err := netip.ParseAddr(a.Identifier); err == nil {
				o.Ranges = append(o.Ranges, netip.PrefixFrom(ip, ip.BitLen()))
			}
		}
	}
	return o, nil
}

// alertSurface journals then sends the alerts (E9 channels).
func (s *Server) alertSurface(ctx context.Context, channels map[string]notify.Channel, as []surface.Alert) error {
	var errs []error
	for _, a := range as {
		if a.Kind == "leak-new" {
			// The ledger cannot be erased and messages leave the instance:
			// the address is masked there (it stays in the console's view).
			a.Detail = emailRE.ReplaceAllStringFunc(a.Detail, maskEmail)
		}
		if err := s.w.Journal("ghost-console", "surface."+a.Kind, map[string]string{"asset": a.Asset, "severity": a.Severity, "detail": a.Detail}); err != nil {
			return err
		}
		if a.Severity == "info" {
			continue
		}
		m := notify.Message{Alert: "surface-" + a.Kind + "-" + a.At.Format("20060102T150405Z"), Rule: "surface." + a.Kind, Title: a.Detail, Severity: a.Severity,
			Org: s.w.Org, Count: 1, FirstSeen: a.At, LastSeen: a.At, Explain: notify.Plain{What: a.Detail,
				Consequence: "Ce qui est exposé sur Internet est la première chose qu'un acteur non autorisé examine.", Action: a.Advice, Urgency: urgency(a.Severity)}}
		for _, ch := range channels {
			if err := ch.Send(ctx, m); err != nil {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}

var emailRE = regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+`)

// maskEmail keeps the first letter and the domain: a***@acme.example.
func maskEmail(e string) string {
	at := strings.IndexByte(e, '@')
	if at < 1 {
		return e
	}
	return e[:1] + "***" + e[at:]
}

func urgency(sev string) string {
	if sev == "high" {
		return "dans la journée"
	}
	return "dans la semaine"
}

// SurfaceRound checks the proven domains once and alerts on the changes.
func (s *Server) SurfaceRound(ctx context.Context, channels map[string]notify.Channel) ([]surface.Alert, error) {
	w, err := s.surfaceWatch()
	if err != nil {
		return nil, err
	}
	owned, err := s.ownedAssets(ctx)
	if err != nil {
		return nil, err
	}
	as, rerr := w.Round(ctx, owned, s.cfg.Now())
	return as, errors.Join(rerr, s.alertSurface(ctx, channels, as))
}

// WatchSurface runs SurfaceRound every 6 hours until ctx ends.
func (s *Server) WatchSurface(ctx context.Context, channels map[string]notify.Channel, warn func(error)) {
	t := time.NewTicker(6 * time.Hour)
	defer t.Stop()
	for {
		if _, err := s.SurfaceRound(ctx, channels); err != nil && warn != nil {
			warn(err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// addNetmap compares a mandated mapping run (ghostd assess) with the last
// one, for the proven public addresses.
func (s *Server) addNetmap(ctx context.Context, raw []byte) (string, error) {
	var m netmap.Map
	if err := json.Unmarshal(raw, &m); err != nil || m.Format == "" {
		return "", errors.New("carte réseau illisible (sortie de ghostd assess attendue)")
	}
	w, err := s.surfaceWatch()
	if err != nil {
		return "", err
	}
	owned, err := s.ownedAssets(ctx)
	if err != nil {
		return "", err
	}
	as, err := w.ObserveMap(m, owned, s.cfg.Now())
	if err != nil {
		return "", err
	}
	if err := s.alertSurface(ctx, s.cfg.Channels, as); err != nil {
		return "", err
	}
	return fmt.Sprintf("surface exposée : %d changement(s)", len(as)), nil
}

func (s *Server) surfaceGet(w http.ResponseWriter, r *http.Request) {
	sw, err := s.surfaceWatch()
	if err != nil {
		fail(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, sw.Summary())
}
