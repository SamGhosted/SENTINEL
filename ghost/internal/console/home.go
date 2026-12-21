// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package console

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/home"
	"github.com/SamGhosted/SENTINEL/ghost/internal/homedns"
	"github.com/SamGhosted/SENTINEL/ghost/internal/oui"
)

// Home mode (docs/ghost/MAISON.md). Enabled when the workspace has a
// "maison" directory (install.sh --maison, or Administration). A watcher
// gathers, every two minutes, what the machine already sees without
// sending anything (kernel neighbour table, DNS filter, inventory,
// exploited vulnerabilities, postures sent by the agents) and, every hour,
// reads the box's UPnP forwardings (journaled). Signals become a few
// incidents explained in plain French (internal/home).

type homeState struct {
	mu       sync.Mutex
	reg      *home.Registry
	book     *home.Book
	gw       *home.Gateway
	mappings []home.Mapping
	upnpAt   time.Time
	upnpErr  string
	seen     map[string]bool // signals already turned into events
	dnsOff   int64
	postures map[string]home.Posture
	lastRun  time.Time
	oui      oui.Table
}

var homeOnce sync.Map // workspace dir -> *homeState

// HomeEnabled reports whether the workspace is in home mode.
func (w *Workspace) HomeEnabled() bool {
	st, err := os.Stat(w.path("maison"))
	return err == nil && st.IsDir()
}

func (w *Workspace) home() (*homeState, error) {
	if v, ok := homeOnce.Load(w.Dir); ok {
		return v.(*homeState), nil
	}
	dir := w.path("maison")
	reg, err := home.OpenRegistry(dir)
	if err != nil {
		return nil, err
	}
	book, err := home.OpenBook(dir)
	if err != nil {
		return nil, err
	}
	h := &homeState{reg: reg, book: book, seen: map[string]bool{}, postures: map[string]home.Posture{}, oui: oui.Default()}
	if raw, err := os.ReadFile(filepath.Join(dir, "etat.json")); err == nil { // #nosec G304 -- the console's own workspace
		var st struct {
			Seen   map[string]bool         `json:"seen"`
			DNSOff int64                   `json:"dns_offset"`
			PCs    map[string]home.Posture `json:"postures"`
		}
		if json.Unmarshal(raw, &st) == nil {
			if st.Seen != nil {
				h.seen = st.Seen
			}
			if st.PCs != nil {
				h.postures = st.PCs
			}
			h.dnsOff = st.DNSOff
		}
	}
	v, _ := homeOnce.LoadOrStore(w.Dir, h)
	return v.(*homeState), nil
}

func (w *Workspace) saveHome(h *homeState) {
	_ = h.reg.Save()
	_ = h.book.Save()
	h.mu.Lock()
	b, _ := json.MarshalIndent(map[string]any{"seen": h.seen, "dns_offset": h.dnsOff, "postures": h.postures}, "", " ")
	h.mu.Unlock()
	tmp := w.path("maison", ".etat.part")
	if os.WriteFile(tmp, b, 0o600) == nil {
		_ = os.Rename(tmp, w.path("maison", "etat.json"))
	}
}

// arpFile is the kernel's neighbour table (Linux).
var arpFile = "/proc/net/arp"

// HomeTick gathers the signals once. upnp asks the box too.
func (w *Workspace) HomeTick(ctx context.Context, now time.Time, upnp bool) error {
	if !w.HomeEnabled() {
		return nil
	}
	h, err := w.home()
	if err != nil {
		return err
	}
	var obs []home.Observation
	if f, err := os.Open(arpFile); err == nil {
		obs = append(obs, home.ReadARP(f, now)...)
		_ = f.Close()
	}
	// Devices that use the DNS filter.
	dnsDir := w.path("maison", "dns")
	if raw, err := os.ReadFile(filepath.Join(dnsDir, "clients.json")); err == nil { // #nosec G304 -- written by ghost-dns in the workspace
		var c struct {
			Clients map[string]time.Time `json:"clients"`
		}
		if json.Unmarshal(raw, &c) == nil {
			for ip, at := range c.Clients {
				if now.Sub(at) < 15*time.Minute {
					obs = append(obs, home.Observation{IP: ip, Source: "dns", At: at})
				}
			}
		}
	}
	// The inventory (network assessments, collections).
	if inv := w.Inventory(); inv != nil {
		for _, d := range inv.Devices {
			for i, a := range d.Addresses {
				o := home.Observation{IP: a, Vendor: d.Vendor.Value, Kind: d.Type.Value, Source: "inventaire", At: d.LastSeen}
				if i < len(d.MACs) {
					o.MAC = d.MACs[i]
				}
				obs = append(obs, o)
			}
		}
	}
	// The computers with an agent.
	h.mu.Lock()
	for _, p := range h.postures {
		for i, ip := range p.IPs {
			o := home.Observation{IP: ip, Kind: "ordinateur", Source: "agent", At: p.At}
			if i < len(p.MACs) {
				o.MAC = p.MACs[i]
			}
			obs = append(obs, o)
		}
	}
	h.mu.Unlock()
	for i := range obs {
		if obs[i].Vendor == "" && obs[i].MAC != "" {
			obs[i].Vendor = h.oui.Lookup(obs[i].MAC)
		}
	}
	ev := h.reg.Observe(obs, now)
	ev = append(ev, w.homeDNSEvents(h, dnsDir)...)
	ev = append(ev, w.homeVulnEvents(h, now)...)
	if upnp {
		ev = append(ev, w.homeUPnP(ctx, h, now)...)
	}
	for i := range ev {
		if ev[i].Label == "" && ev[i].Device != "" {
			ev[i].Label = h.reg.Label(ev[i].Device)
		}
	}
	opened := h.book.Add(ev, now)
	for _, in := range opened {
		_ = w.Journal("ghost-maison", "home.incident", map[string]string{"incident": in.ID, "rule": in.Rule, "severity": in.Severity, "device": in.Label})
	}
	h.mu.Lock()
	h.lastRun = now
	h.mu.Unlock()
	w.saveHome(h)
	return nil
}

// homeDNSEvents reads the lookups the DNS filter blocked since last time.
func (w *Workspace) homeDNSEvents(h *homeState, dir string) []home.Event {
	p := filepath.Join(dir, "bloques.jsonl")
	f, err := os.Open(p) // #nosec G304 -- our own directory
	if err != nil {
		return nil
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil
	}
	h.mu.Lock()
	off := h.dnsOff
	h.mu.Unlock()
	if st.Size() < off { // rotated
		off = 0
	}
	if _, err := f.Seek(off, io.SeekStart); err != nil {
		return nil
	}
	var ev []home.Event
	per := map[string]int{}
	rd := bufio.NewReader(io.LimitReader(f, 8<<20))
	read := off
	for {
		line, err := rd.ReadBytes('\n')
		if err != nil {
			break
		}
		read += int64(len(line))
		var b homedns.Blocked
		if json.Unmarshal(line, &b) != nil {
			continue
		}
		dev := "ip:" + b.Client
		if d, ok := h.reg.ByIP(b.Client); ok {
			dev = d.Key
		}
		// At most 20 events per device and pass: the count says the rest.
		if per[dev]++; per[dev] > 20 {
			continue
		}
		ev = append(ev, home.Event{At: b.At, Kind: "domaine-bloqué", Device: dev, Detail: "accès bloqué à " + b.Domain + " (liste " + b.List + ")", Severity: "low"})
	}
	h.mu.Lock()
	h.dnsOff = read
	h.mu.Unlock()
	return ev
}

// homeVulnEvents reports, once, each exploited vulnerability (CISA KEV)
// found on a device of the home.
func (w *Workspace) homeVulnEvents(h *homeState, now time.Time) []home.Event {
	var ev []home.Event
	for _, r := range w.VulnReports() {
		for _, v := range r.Vulns {
			if !v.KEV {
				continue
			}
			k := "kev|" + r.Host + "|" + v.ID
			h.mu.Lock()
			done := h.seen[k]
			h.seen[k] = true
			h.mu.Unlock()
			if done {
				continue
			}
			dev := "ip:" + r.Host
			if d, ok := h.reg.ByIP(r.Host); ok {
				dev = d.Key
			}
			sev := "high"
			if v.Ransomware {
				sev = "critical"
			}
			fix := "pas encore de correctif"
			if v.Fixed != "" {
				fix = "corrigée en " + v.Fixed
			}
			ev = append(ev, home.Event{At: now, Kind: "faille-exploitée", Device: dev, Detail: v.ID + " dans " + v.Package + " (" + fix + ")", Severity: sev})
		}
	}
	return ev
}

// homeUPnP reads the box's forwardings (journaled first) and reports the
// dangerous ones once.
func (w *Workspace) homeUPnP(ctx context.Context, h *homeState, now time.Time) []home.Event {
	if err := w.Journal("ghost-maison", "home.upnp.read", map[string]string{}); err != nil {
		return nil
	}
	h.mu.Lock()
	gw := h.gw
	h.mu.Unlock()
	var err error
	if gw == nil {
		gw, err = home.Discover(ctx, 3*time.Second)
	}
	var maps []home.Mapping
	if err == nil {
		maps, err = gw.Mappings(ctx)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.upnpAt = now
	if err != nil {
		h.gw, h.mappings, h.upnpErr = nil, nil, err.Error()
		return nil
	}
	h.gw, h.mappings, h.upnpErr = gw, maps, ""
	var ev []home.Event
	for _, m := range maps {
		k := fmt.Sprintf("upnp|%s|%d|%s|%d", m.Internal, m.External, m.Protocol, m.InternalPrt)
		if h.seen[k] {
			continue
		}
		h.seen[k] = true
		sev := "info"
		if m.Risky != "" {
			sev = "high"
		}
		dev := "ip:" + m.Internal
		if d, ok := h.reg.ByIP(m.Internal); ok {
			dev = d.Key
		}
		detail := fmt.Sprintf("port %d (%s) de la box redirigé vers %s:%d", m.External, m.Protocol, m.Internal, m.InternalPrt)
		if m.Risky != "" {
			detail += " : " + m.Risky
		}
		ev = append(ev, home.Event{At: now, Kind: "port-ouvert", Device: dev, Detail: detail, Severity: sev})
	}
	return ev
}

// HomeLoop runs the watcher until ctx ends (started by ghost-console).
func (w *Workspace) HomeLoop(ctx context.Context) {
	t := time.NewTicker(2 * time.Minute)
	defer t.Stop()
	var lastUPnP time.Time
	for {
		now := time.Now()
		up := now.Sub(lastUPnP) >= time.Hour
		if up {
			lastUPnP = now
		}
		_ = w.HomeTick(ctx, now, up)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// LocalNetworks lists the home networks this machine is on (IPv4, private).
func LocalNetworks() []string {
	var out []string
	ifs, _ := net.Interfaces()
	for _, i := range ifs {
		if i.Flags&net.FlagUp == 0 || i.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := i.Addrs()
		for _, a := range addrs {
			n, ok := a.(*net.IPNet)
			if !ok || n.IP.To4() == nil || !n.IP.IsPrivate() {
				continue
			}
			ones, _ := n.Mask.Size()
			if ones < 16 {
				ones = 24 // never more than a /24 by default at home
				n.Mask = net.CIDRMask(24, 32)
			}
			out = append(out, (&net.IPNet{IP: n.IP.Mask(n.Mask), Mask: n.Mask}).String())
		}
	}
	sort.Strings(out)
	return out
}

// ---------------------------------------------------------------- API

func (s *Server) homeRoutes() {
	s.mux.HandleFunc("GET /api/home", s.need(RoleReader, s.homeGet))
	s.mux.HandleFunc("POST /api/home/enable", s.need(RoleAdmin, s.homeEnable))
	s.mux.HandleFunc("POST /api/home/refresh", s.need(RoleAnalyst, s.homeRefresh))
	s.mux.HandleFunc("POST /api/home/device", s.need(RoleAnalyst, s.homeDevice))
	s.mux.HandleFunc("POST /api/home/incident/close", s.need(RoleAnalyst, s.homeClose))
	s.mux.HandleFunc("POST /api/home/upnp/close", s.need(RoleAdmin, s.homeUPnPClose))
	s.mux.HandleFunc("GET /api/home/blocklist", s.need(RoleReader, s.homeOwnList))
	s.mux.HandleFunc("POST /api/home/blocklist", s.need(RoleAdmin, s.homeOwnListSet))
}

func (s *Server) homeGet(w http.ResponseWriter, _ *http.Request) {
	out := map[string]any{"enabled": s.w.HomeEnabled(), "networks": LocalNetworks(), "confirmed": []string{}}
	if n, ok := s.w.networks(); ok {
		out["confirmed"] = n.Ranges
	}
	if !s.w.HomeEnabled() {
		writeJSON(w, http.StatusOK, out)
		return
	}
	h, err := s.w.home()
	if err != nil {
		fail(w, http.StatusInternalServerError, "état du mode Maison illisible")
		return
	}
	now := s.cfg.Now()
	incidents, events := h.book.Snapshot(60)
	devices := h.reg.List()
	h.mu.Lock()
	maps := append([]home.Mapping(nil), h.mappings...)
	pcs := make([]home.Posture, 0, len(h.postures))
	for _, p := range h.postures {
		pcs = append(pcs, p)
	}
	upnp := map[string]any{"checked": h.upnpAt, "error": h.upnpErr, "mappings": maps}
	if h.gw != nil {
		upnp["box"] = h.gw.Name
	}
	last := h.lastRun
	h.mu.Unlock()
	sort.Slice(pcs, func(i, j int) bool { return pcs[i].Host < pcs[j].Host })

	// DNS filter state.
	dns := map[string]any{"active": false}
	var activity map[string]homednsActivity
	if raw, err := os.ReadFile(s.w.path("maison", "dns", "clients.json")); err == nil {
		var c struct {
			Clients  map[string]time.Time       `json:"clients"`
			Activity map[string]homednsActivity `json:"activity"`
			Domains  int                        `json:"domains"`
			At       time.Time                  `json:"at"`
		}
		if json.Unmarshal(raw, &c) == nil {
			recent := 0
			for _, at := range c.Clients {
				if now.Sub(at) < 24*time.Hour {
					recent++
				}
			}
			activity = c.Activity
			dns = map[string]any{"active": now.Sub(c.At) < 10*time.Minute && recent > 0, "running": now.Sub(c.At) < 10*time.Minute,
				"devices": recent, "domains": c.Domains, "at": c.At}
		}
	}
	blocked24 := 0
	for _, e := range events {
		if e.Kind == "domaine-bloqué" && now.Sub(e.At) < 24*time.Hour {
			blocked24++
		}
	}
	dns["blocked_24h"] = blocked24

	f := home.Facts{OpenIncidents: map[string]int{}, Watched: !last.IsZero() && len(devices) > 0, DNSFilter: dns["active"] == true}
	for _, in := range incidents {
		if in.State == "ouvert" {
			f.OpenIncidents[in.Severity]++
		}
	}
	for _, d := range devices {
		if d.Verdict == home.Unknown {
			f.UnknownDevices++
		}
	}
	for _, m := range maps {
		if m.Risky != "" {
			f.RiskyForwarding++
		}
	}
	for _, r := range s.w.VulnReports() {
		f.ExploitedVulns += r.KEVCount
	}
	for _, p := range pcs {
		if pr := p.Protected(); pr != nil && !*pr {
			off := false
			f.PCProtected = &off
		} else if pr != nil && f.PCProtected == nil {
			on := true
			f.PCProtected = &on
		}
	}
	score, why := home.Score(f)
	out["score"], out["why"], out["last_run"] = score, why, last
	out["devices"], out["incidents"], out["events"] = devices, incidents, events
	out["details"] = s.w.homeDetails(devices, activity, incidents, now)
	out["upnp"], out["dns"], out["pcs"] = upnp, dns, pcs
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) homeEnable(w http.ResponseWriter, r *http.Request) {
	s.act(w, r, "home.enable", map[string]string{}, func() (any, error) {
		for _, d := range []string{"maison", filepath.Join("maison", "dns"), filepath.Join("maison", "listes")} {
			if err := os.MkdirAll(s.w.path(d), 0o700); err != nil {
				return nil, err
			}
		}
		return map[string]string{"message": "Mode Maison activé : la surveillance démarre (premier relevé dans deux minutes)."}, nil
	})
}

func (s *Server) homeRefresh(w http.ResponseWriter, r *http.Request) {
	if !s.w.HomeEnabled() {
		fail(w, http.StatusConflict, "le mode Maison n'est pas activé")
		return
	}
	s.act(w, r, "home.refresh", map[string]string{}, func() (any, error) {
		ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
		defer cancel()
		if err := s.w.HomeTick(ctx, s.cfg.Now(), true); err != nil {
			return nil, err
		}
		return map[string]string{"message": "Relevé terminé."}, nil
	})
}

func (s *Server) homeDevice(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Key     string `json:"key"`
		Verdict string `json:"verdict"`
		Name    string `json:"name"`
		Kind    string `json:"kind"`
	}
	if err := readJSON(r, 4<<10, &in); err != nil || in.Key == "" {
		fail(w, http.StatusBadRequest, "appareil attendu")
		return
	}
	h, err := s.w.home()
	if err != nil || !s.w.HomeEnabled() {
		fail(w, http.StatusConflict, "le mode Maison n'est pas activé")
		return
	}
	s.act(w, r, "home.device", map[string]string{"device": in.Key, "verdict": in.Verdict, "name": in.Name}, func() (any, error) {
		if err := h.reg.Set(in.Key, in.Verdict, in.Name, in.Kind); err != nil {
			return nil, err
		}
		s.w.saveHome(h)
		return map[string]string{"message": "Appareil enregistré."}, nil
	})
}

func (s *Server) homeClose(w http.ResponseWriter, r *http.Request) {
	var in struct {
		ID string `json:"id"`
	}
	if err := readJSON(r, 4<<10, &in); err != nil || in.ID == "" {
		fail(w, http.StatusBadRequest, "incident attendu")
		return
	}
	h, err := s.w.home()
	if err != nil || !s.w.HomeEnabled() {
		fail(w, http.StatusConflict, "le mode Maison n'est pas activé")
		return
	}
	s.act(w, r, "home.incident.close", map[string]string{"incident": in.ID}, func() (any, error) {
		if err := h.book.Close(in.ID, sessionOf(r).User, s.cfg.Now()); err != nil {
			return nil, err
		}
		s.w.saveHome(h)
		return map[string]string{"message": "Incident marqué comme traité."}, nil
	})
}

func (s *Server) homeUPnPClose(w http.ResponseWriter, r *http.Request) {
	var in struct {
		External int    `json:"external_port"`
		Protocol string `json:"protocol"`
	}
	if err := readJSON(r, 4<<10, &in); err != nil {
		fail(w, http.StatusBadRequest, "redirection attendue")
		return
	}
	h, err := s.w.home()
	if err != nil || !s.w.HomeEnabled() {
		fail(w, http.StatusConflict, "le mode Maison n'est pas activé")
		return
	}
	h.mu.Lock()
	gw := h.gw
	var found bool
	for _, m := range h.mappings {
		found = found || (m.External == in.External && strings.EqualFold(m.Protocol, in.Protocol))
	}
	h.mu.Unlock()
	if gw == nil || !found {
		fail(w, http.StatusConflict, "redirection inconnue : actualisez la page")
		return
	}
	s.act(w, r, "home.upnp.close", map[string]string{"port": fmt.Sprint(in.External), "protocol": in.Protocol}, func() (any, error) {
		ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		defer cancel()
		if err := gw.Delete(ctx, in.External, in.Protocol); err != nil {
			return nil, err
		}
		h.mu.Lock()
		kept := h.mappings[:0]
		for _, m := range h.mappings {
			if !(m.External == in.External && strings.EqualFold(m.Protocol, in.Protocol)) {
				kept = append(kept, m)
			}
		}
		h.mappings = kept
		h.mu.Unlock()
		return map[string]string{"message": "Redirection fermée sur la box. Si l'appareil la rouvre, désactivez l'UPnP dans la box."}, nil
	})
}

// The owner's own list of domains to block (maison/listes/perso.txt).
func (s *Server) homeOwnList(w http.ResponseWriter, _ *http.Request) {
	raw, _ := os.ReadFile(s.w.path("maison", "listes", "perso.txt"))
	writeJSON(w, http.StatusOK, map[string]string{"list": string(raw)})
}

func (s *Server) homeOwnListSet(w http.ResponseWriter, r *http.Request) {
	var in struct {
		List string `json:"list"`
	}
	if err := readJSON(r, 512<<10, &in); err != nil || len(in.List) > 256<<10 {
		fail(w, http.StatusBadRequest, "liste attendue (256 Kio au plus)")
		return
	}
	if !s.w.HomeEnabled() {
		fail(w, http.StatusConflict, "le mode Maison n'est pas activé")
		return
	}
	var l homedns.List
	homedns.ParseList(strings.NewReader(in.List), "perso", &l)
	s.act(w, r, "home.blocklist.set", map[string]string{"domains": fmt.Sprint(l.Size())}, func() (any, error) {
		dir := s.w.path("maison", "listes")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, err
		}
		tmp := filepath.Join(dir, ".perso.part")
		if err := os.WriteFile(tmp, []byte(in.List), 0o600); err != nil {
			return nil, err
		}
		if err := os.Rename(tmp, filepath.Join(dir, "perso.txt")); err != nil {
			return nil, err
		}
		return map[string]string{"message": fmt.Sprintf("Liste enregistrée : %d domaine(s) bloqué(s) en plus des listes officielles.", l.Size())}, nil
	})
}

// ---------------------------------------------------------------- agents

// errAgentCert: the agent did not present a valid certificate.
var errAgentCert = errors.New("certificat d'agent non reconnu, expiré ou révoqué")

// PostureHandler serves POST /v1/agent/posture on the agents' server: an
// enrolled agent sends the state of its computer. The agent's identity
// comes from its certificate.
func (w *Workspace) PostureHandler() http.Handler {
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.TLS == nil {
			http.Error(rw, "POST en TLS attendu", http.StatusMethodNotAllowed)
			return
		}
		now := time.Now().UTC()
		agent, err := w.verifyAgent(r.TLS.PeerCertificates, now)
		if err != nil {
			http.Error(rw, err.Error(), http.StatusForbidden)
			return
		}
		var p home.Posture
		if err := json.NewDecoder(http.MaxBytesReader(rw, r.Body, 64<<10)).Decode(&p); err != nil {
			http.Error(rw, "état illisible", http.StatusBadRequest)
			return
		}
		if err := w.RecordPosture(agent, p, now); err != nil {
			http.Error(rw, err.Error(), http.StatusServiceUnavailable)
			return
		}
		writeJSON(rw, http.StatusOK, map[string]string{"ok": "1"})
	})
}

// RecordPosture keeps a computer's state and turns its changes into events.
func (w *Workspace) RecordPosture(agent string, p home.Posture, now time.Time) error {
	if !w.HomeEnabled() {
		return errors.New("le mode Maison n'est pas activé")
	}
	h, err := w.home()
	if err != nil {
		return err
	}
	p.Agent, p.At = agent, now
	if len(p.Host) > 100 {
		p.Host = p.Host[:100]
	}
	if p.Host == "" {
		p.Host = agent
	}
	for _, l := range []*[]string{&p.IPs, &p.MACs, &p.Admins, &p.Startup} {
		if len(*l) > 50 {
			*l = (*l)[:50]
		}
	}
	h.mu.Lock()
	prev, had := h.postures[agent]
	h.postures[agent] = p
	h.mu.Unlock()
	dev := "agent:" + agent
	for _, ip := range p.IPs {
		if d, ok := h.reg.ByIP(ip); ok {
			dev = d.Key
			break
		}
	}
	var pp *home.Posture
	if had {
		pp = &prev
	}
	ev := home.Diff(pp, p, dev)
	if !strings.HasPrefix(dev, "agent:") {
		if l := h.reg.Label(dev); l != "" {
			for i := range ev {
				ev[i].Label = l
			}
		}
	}
	for _, in := range h.book.Add(ev, now) {
		_ = w.Journal("agent:"+agent, "home.incident", map[string]string{"incident": in.ID, "rule": in.Rule, "severity": in.Severity})
	}
	w.saveHome(h)
	return nil
}

// fillHomeDemo adds a fictitious home network to a demonstration workspace:
// devices, a box with a risky forwarding, the DNS filter at work and two
// computers, one of them with its antivirus turned off.
func fillHomeDemo(w *Workspace, now time.Time) error {
	for _, d := range []string{"maison", filepath.Join("maison", "dns"), filepath.Join("maison", "listes")} {
		if err := os.MkdirAll(w.path(d), 0o700); err != nil {
			return err
		}
	}
	h, err := w.home()
	if err != nil {
		return err
	}
	t := now.Add(-3 * time.Hour)
	obs := []home.Observation{
		{MAC: "f4:ca:e5:00:00:01", IP: "192.168.1.1", Vendor: "Livebox (Sagemcom)", Kind: "box", Source: "arp", At: t},
		{MAC: "3c:22:fb:00:00:20", IP: "192.168.1.20", Vendor: "Dell", Kind: "pc", Source: "arp", At: t},
		{MAC: "a4:83:e7:00:00:21", IP: "192.168.1.21", Vendor: "Lenovo", Kind: "pc", Source: "arp", At: t},
		{MAC: "dc:a6:32:00:00:30", IP: "192.168.1.30", Vendor: "Samsung", Kind: "téléphone", Source: "arp", At: t},
		{MAC: "00:62:6e:00:00:40", IP: "192.168.1.40", Vendor: "Hikvision", Kind: "caméra", Source: "arp", At: t},
	}
	h.reg.Observe(obs, t)
	for k, n := range map[string]string{"f4:ca:e5:00:00:01": "Box", "3c:22:fb:00:00:20": "PC du salon", "a4:83:e7:00:00:21": "Portable de Léa", "dc:a6:32:00:00:30": "Téléphone de Sam"} {
		if err := h.reg.Set(k, home.Mine, n, ""); err != nil {
			return err
		}
	}
	h.book.Add(h.reg.Observe([]home.Observation{{MAC: "02:1a:11:00:00:66", IP: "192.168.1.66", Source: "arp", At: now.Add(-40 * time.Minute)}}, now.Add(-40*time.Minute)), now)
	cam := home.Mapping{External: 554, Protocol: "TCP", Internal: "192.168.1.40", InternalPrt: 554, Description: "camera", Enabled: true}
	cam.Risky = home.RiskOf(554)
	h.mu.Lock()
	h.gw = &home.Gateway{Name: "Livebox 6 (démonstration)"}
	h.mappings, h.upnpAt, h.lastRun = []home.Mapping{cam}, now.Add(-20*time.Minute), now.Add(-time.Minute)
	h.mu.Unlock()
	h.book.Add([]home.Event{{At: now.Add(-20 * time.Minute), Kind: "port-ouvert", Device: "00:62:6e:00:00:40", Label: h.reg.Label("00:62:6e:00:00:40"),
		Detail: "la box ouvre le port 554/TCP vers 192.168.1.40 : " + cam.Risky, Severity: "high"}}, now)
	var blocked []byte
	for i, d := range []string{"cdn-update.example", "login-banque.example", "cdn-update.example"} {
		blocked = fmt.Appendf(blocked, `{"at":%q,"client":"192.168.1.20","domain":%q,"list":"dns-malware"}`+"\n", now.Add(-time.Duration(30-i)*time.Minute).UTC().Format(time.RFC3339), d)
	}
	if err := os.WriteFile(w.path("maison", "dns", "bloques.jsonl"), blocked, 0o600); err != nil {
		return err
	}
	clients := fmt.Sprintf(`{"clients":{"192.168.1.20":%q,"192.168.1.21":%q,"192.168.1.30":%q},"domains":412873,"at":%q}`,
		now.Format(time.RFC3339), now.Format(time.RFC3339), now.Format(time.RFC3339), now.Format(time.RFC3339))
	if err := os.WriteFile(w.path("maison", "dns", "clients.json"), []byte(clients), 0o600); err != nil {
		return err
	}
	// The demonstration never reads this machine's real neighbours.
	real := arpFile
	arpFile = filepath.Join(w.path("maison"), "pas-de-table-arp")
	err = w.HomeTick(context.Background(), now, false)
	arpFile = real
	if err != nil {
		return err
	}
	on, off := true, false
	if err := w.RecordPosture("pc-salon", home.Posture{Host: "PC-SALON", OS: "Windows 11 Famille", IPs: []string{"192.168.1.20"}, Antivirus: "Microsoft Defender",
		AntivirusOn: &off, Firewall: &on, UpdatesPending: 3, RemoteDesktop: &off, FailedLogons: 2, Admins: []string{"Sam"}, DiskEncrypted: &off}, now); err != nil {
		return err
	}
	return w.RecordPosture("portable-lea", home.Posture{Host: "PORTABLE-LEA", OS: "Windows 11 Famille", IPs: []string{"192.168.1.21"}, Antivirus: "Microsoft Defender",
		AntivirusOn: &on, Firewall: &on, SignaturesAge: 1, RemoteDesktop: &off, Admins: []string{"Léa"}, DiskEncrypted: &on}, now)
}

type homednsActivity struct {
	Day     string `json:"day"`
	Queries int    `json:"queries"`
	Blocked int    `json:"blocked"`
}

// deviceDetail is everything GHOST knows about one device, in plain words.
type deviceDetail struct {
	Kind       string         `json:"kind"`
	KindWhy    string         `json:"kind_why"`
	Hostname   string         `json:"hostname,omitempty"`
	OS         string         `json:"os,omitempty"`
	Scanned    bool           `json:"scanned"` // seen by a network analysis
	Services   []home.Service `json:"services"`
	Weaknesses []weakness     `json:"weaknesses"`
	Queries    int            `json:"queries_today"`
	Blocked    int            `json:"blocked_today"`
	OpenIssues int            `json:"open_issues"`
	Risks      []string       `json:"risks"`
	Do         []string       `json:"do"`
	Level      string         `json:"level"` // ok, low, medium, high, critical
}

type weakness struct {
	Title    string `json:"title"`
	Severity string `json:"severity"`
	Where    string `json:"where,omitempty"`
}

var homeSevRank = map[string]int{"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

// homeDetails joins, per device, the analysis (services, findings,
// vulnerabilities), the DNS filter's counts and the open problems.
func (w *Workspace) homeDetails(devs []home.Device, act map[string]homednsActivity, inc []home.Incident, now time.Time) map[string]deviceDetail {
	gw := home.DefaultGateway()
	today := now.UTC().Format("2006-01-02")
	out := map[string]deviceDetail{}
	inv := w.Inventory()
	sets := w.Sets()
	vulns := w.VulnReports()
	for _, d := range devs {
		dt := deviceDetail{Services: []home.Service{}, Weaknesses: []weakness{}, Risks: []string{}, Do: []string{}}
		level := 0
		raise := func(sev string) {
			if homeSevRank[sev] > level {
				level = homeSevRank[sev]
			}
		}
		var ports []int
		if inv != nil {
			for _, x := range inv.Devices {
				match := false
				for _, a := range x.Addresses {
					match = match || a == d.IP
				}
				for _, m := range x.MACs {
					match = match || (d.MAC != "" && strings.EqualFold(m, d.MAC))
				}
				if !match {
					continue
				}
				dt.Scanned = true
				dt.Hostname, dt.OS = x.Hostname.Value, x.OS.Value
				for _, sv := range x.Services {
					e := home.Explain(sv.Port, sv.Protocol, strings.TrimSpace(sv.Product+" "+sv.Version))
					dt.Services = append(dt.Services, e)
					ports = append(ports, sv.Port)
					if e.Risk != "" {
						dt.Risks = append(dt.Risks, e.What+" : "+e.Risk)
						raise(e.Level)
					}
				}
			}
		}
		for _, st := range sets {
			for _, f := range st.Findings {
				host := f.Target
				if h, _, err := net.SplitHostPort(host); err == nil {
					host = h
				}
				if host != d.IP || len(dt.Weaknesses) >= 30 {
					continue
				}
				dt.Scanned = true
				dt.Weaknesses = append(dt.Weaknesses, weakness{Title: f.Title, Severity: string(f.Severity), Where: f.Target})
				raise(string(f.Severity))
			}
		}
		for _, r := range vulns {
			if r.Host != d.IP {
				continue
			}
			for _, v := range r.Vulns {
				if len(dt.Weaknesses) >= 30 {
					break
				}
				sev := "medium"
				t := "faille " + v.ID + " dans " + v.Package
				if v.KEV {
					sev, t = "high", t+" (activement exploitée)"
				}
				dt.Weaknesses = append(dt.Weaknesses, weakness{Title: t, Severity: sev})
				raise(sev)
			}
		}
		dt.Kind, dt.KindWhy = home.Guess(d.IP, d.MAC, d.Vendor, dt.Hostname, dt.OS, ports, d.IP == gw)
		if a, ok := act[d.IP]; ok && a.Day == today {
			dt.Queries, dt.Blocked = a.Queries, a.Blocked
			if a.Blocked > 0 {
				dt.Risks = append(dt.Risks, fmt.Sprintf("a essayé %d fois aujourd'hui de joindre des sites dangereux (bloqués)", a.Blocked))
				raise("medium")
			}
		}
		for _, i := range inc {
			if i.Device == d.Key && i.State == "ouvert" {
				dt.OpenIssues++
				raise(i.Severity)
			}
		}
		if d.Verdict == home.Unknown {
			dt.Do = append(dt.Do, "Dites s'il est à vous (bouton « Modifier ») : un appareil inconnu peut être un voisin ou un intrus sur votre Wi-Fi.")
		}
		if d.Verdict == home.Refused {
			dt.Do = append(dt.Do, "Changez le mot de passe Wi-Fi de la box pour qu'il ne puisse plus revenir.")
		}
		if !dt.Scanned {
			dt.Do = append(dt.Do, "Lancez « Analyser mon réseau » (Accueil) pour voir ses services et ses faiblesses.")
		}
		for _, sv := range dt.Services {
			if sv.Level == "high" || sv.Level == "medium" {
				dt.Do = append(dt.Do, "Si vous n'utilisez pas « "+sv.What+" », désactivez-le dans les réglages de l'appareil.")
			}
		}
		if len(dt.Weaknesses) > 0 {
			dt.Do = append(dt.Do, "Mettez l'appareil à jour (réglages › mise à jour du logiciel ou du micrologiciel).")
		}
		if dt.Kind == "box Internet ou routeur" || dt.Kind == "caméra" || dt.Kind == "stockage réseau (NAS)" {
			dt.Do = append(dt.Do, "Changez le mot de passe d'administration d'origine, s'il ne l'a jamais été.")
		}
		dt.Level = []string{"ok", "low", "medium", "high", "critical"}[level]
		out[d.Key] = dt
	}
	return out
}
