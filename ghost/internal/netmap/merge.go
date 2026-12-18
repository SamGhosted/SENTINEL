// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package netmap

import (
	"crypto/sha256"
	"encoding/hex"
	"net"
	"sort"
	"strconv"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/discovery"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/fingerprint"
)

type merger struct {
	hosts   map[string]*devAcc
	sources []Source
	// shared items for relations: kind -> key -> endpoints
	shared map[string]map[string][]string
}

type devAcc struct {
	state  string
	closed int
	svcs   map[int]*Service
}

func newMerger() *merger {
	return &merger{hosts: map[string]*devAcc{}, shared: map[string]map[string][]string{}}
}

func (m *merger) share(kind, key, endpoint string) {
	if m.shared[kind] == nil {
		m.shared[kind] = map[string][]string{}
	}
	m.shared[kind][key] = append(m.shared[kind][key], endpoint)
}

func discTLS(t *discovery.TLSInfo) *TLS {
	if t == nil {
		return nil
	}
	names := []string{}
	for _, n := range t.Names {
		if len(names) < maxNames {
			names = append(names, oneLine(n))
		}
	}
	out := &TLS{Version: oneLine(t.Version), CipherSuite: oneLine(t.CipherSuite), Subject: oneLine(t.Subject),
		Issuer: oneLine(t.Issuer), NotAfter: oneLine(t.NotAfter), LeafSHA256: oneLine(t.LeafSHA256)}
	if len(names) > 0 {
		out.Names = names
	}
	return out
}

func (m *merger) addDiscovery(rep discovery.Report, sha, target string) {
	m.sources = append(m.sources, Source{Engine: discovery.Name, Target: target, EvidenceSHA256: sha})
	for _, h := range rep.Hosts {
		d := m.hosts[h.Address]
		if d == nil {
			d = &devAcc{svcs: map[int]*Service{}}
			m.hosts[h.Address] = d
		}
		d.state, d.closed = "up", d.closed+h.ClosedPorts
		for _, s := range h.Services {
			if len(d.svcs) >= maxServicesPerDevice {
				break
			}
			sv := &Service{Port: s.Port, Protocol: oneLine(s.Protocol), Service: oneLine(s.Service),
				Confidence: oneLine(s.Confidence), Banner: oneLine(s.Banner), TLS: discTLS(s.TLS)}
			switch {
			case sv.TLS != nil:
				sv.Basis = "tls-handshake"
			case s.Banner != "" && s.Confidence == discovery.ConfConfirmed:
				sv.Basis = "banner"
			default:
				sv.Basis = "port-convention"
			}
			d.svcs[s.Port] = sv
			ep := net.JoinHostPort(h.Address, strconv.Itoa(s.Port))
			if s.TLS != nil && s.TLS.LeafSHA256 != "" {
				m.share("shares-certificate", s.TLS.LeafSHA256, ep)
			}
			if s.BannerSHA256 != "" {
				m.share("same-banner", s.BannerSHA256, ep)
			}
		}
	}
}

// liveAddresses lists the devices with at least one open port: the only ones
// worth a fingerprint request.
func (m *merger) liveAddresses() []string {
	var out []string
	for a, d := range m.hosts {
		if len(d.svcs) > 0 {
			out = append(out, a)
		}
	}
	sort.Slice(out, func(i, j int) bool { return addrLess(out[i], out[j]) })
	return out
}

// fingerprintPlan is the list of the ports found open and how to read them:
// only what discovery found open is read again.
func (m *merger) fingerprintPlan(addr string, httpPorts map[int]bool) ([]int, string) {
	d := m.hosts[addr]
	var ports []int
	for p := range d.svcs {
		ports = append(ports, p)
	}
	sort.Ints(ports)
	probes := ""
	for _, p := range ports {
		s := d.svcs[p]
		kind := ""
		switch {
		case s.TLS != nil:
			kind = "tls"
		case httpPorts[p]:
			kind = "http"
		}
		if kind != "" {
			if probes != "" {
				probes += ","
			}
			probes += strconv.Itoa(p) + "=" + kind
		}
	}
	return ports, probes
}

func (m *merger) addFingerprint(rep fingerprint.Report, sha, target string) {
	m.sources = append(m.sources, Source{Engine: fingerprint.Name, Target: target, EvidenceSHA256: sha})
	for _, h := range rep.Hosts {
		d := m.hosts[h.Address]
		if d == nil {
			continue // never add what the range sweep did not see
		}
		for _, f := range h.Services {
			s := d.svcs[f.Port]
			if s == nil {
				continue
			}
			if f.Service != "" && f.Service != "unidentified" {
				if s.Service == "unidentified" || f.Confidence == fingerprint.ConfConfirmed || s.Confidence != discovery.ConfConfirmed {
					s.Service, s.Confidence = oneLine(f.Service), oneLine(f.Confidence)
				}
				switch f.Kind {
				case "http", "tls":
					if s.TLS == nil && f.Kind == "http" {
						s.Basis = "http-head"
					}
				case "banner":
					if f.Confidence == fingerprint.ConfConfirmed {
						s.Basis = "banner"
					}
				}
			}
			if v := oneLine(f.Version); v != "" {
				s.Version = v
			}
			if b := oneLine(f.Banner); b != "" {
				s.Banner = b
			}
			if f.TLS != nil {
				if s.TLS == nil {
					s.TLS = &TLS{}
				}
				s.TLS.Version = oneLine(f.TLS.Version)
				if s.TLS.Subject == "" {
					s.TLS.Subject = oneLine(f.TLS.Subject)
				}
				if s.TLS.Issuer == "" {
					s.TLS.Issuer = oneLine(f.TLS.Issuer)
				}
			}
			if s.Version != "" {
				k := sha256.Sum256([]byte(s.Service + "\x00" + s.Version))
				m.share("same-software", hex.EncodeToString(k[:]), net.JoinHostPort(h.Address, strconv.Itoa(f.Port)))
			}
		}
	}
}

func (m *merger) build(now time.Time, pl plan, st Stats) Map {
	out := Map{
		Format: ReportFormat, Engine: Name, Version: Version, Level: "L2",
		GeneratedAt: now.UTC().Format(time.RFC3339), Range: pl.prefix.String(),
		Method: "discovery of the range (one TCP connection per address and port, banner read or TLS handshake), then fingerprint of the ports found open " +
			"(banner, one HEAD request, or TLS handshake); every request through the guarded path; no credentials, no payload",
		Ports: pl.ports, RateLimit: pl.rate, Complete: true,
		Devices: []Device{}, Relations: []Relation{}, Sources: m.sources,
	}
	if out.Sources == nil {
		out.Sources = []Source{}
	}
	for addr, d := range m.hosts {
		dev := Device{Address: addr, State: d.state, ClosedPorts: d.closed, Services: []Service{}}
		for _, s := range d.svcs {
			dev.Services = append(dev.Services, *s)
		}
		sort.Slice(dev.Services, func(i, j int) bool { return dev.Services[i].Port < dev.Services[j].Port })
		dev.Type, dev.TypeConfidence, dev.TypeBasis, dev.OSHints = Infer(dev.Services)
		out.Stats.Services += len(dev.Services)
		out.Devices = append(out.Devices, dev)
	}
	out.Stats.Devices = len(out.Devices)
	out.Stats.Addresses = 1 << (pl.prefix.Addr().BitLen() - pl.prefix.Bits())
	out.Stats.PortsPerAddress = len(pl.ports)
	out.Stats.DiscoveryChunks, out.Stats.Fingerprinted = st.DiscoveryChunks, st.Fingerprinted
	for kind, byKey := range m.shared {
		for key, members := range byKey {
			if len(members) < 2 {
				continue
			}
			sort.Strings(members)
			if len(members) > maxRelationMembers {
				members = members[:maxRelationMembers]
			}
			out.Relations = append(out.Relations, Relation{Kind: kind, Key: key, Members: members})
		}
	}
	sortMap(&out)
	if len(out.Relations) > maxRelations {
		out.Relations = out.Relations[:maxRelations]
	}
	out.Limits = []string{
		"only devices that answered on the listed TCP ports are mapped: a silent or filtered device is not proof of an empty address",
		"a device type is an inference from ports, banners and certificate hints (at most probable), not an identification",
		"a banner or Server header is what the service claims, not proof of the real software or patch level",
		"no server name is presented: virtual hosts are not enumerated; UDP services are not looked at",
		"the map covers the declared range only: names and addresses seen in banners or certificates are never followed",
	}
	return out
}
