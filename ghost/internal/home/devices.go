// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package home is GHOST's home mode (docs/ghost/MAISON.md): one person
// watching their own home network from one machine. It keeps the devices
// seen on the network and the owner's verdict on each (mine / not mine),
// reads the port forwardings the box opened by UPnP, turns the signals of
// the other GHOST parts (DNS filter, exploited vulnerabilities, the PC
// agent) into a few incidents explained in plain French, and gives the
// home a score out of 10.
//
// Nothing here reaches beyond the home network: addresses outside the
// private ranges are ignored, and every action that changes something (a
// forwarding closed) is the caller's to journal first.
package home

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// Verdicts the owner gives a device.
const (
	Unknown = "inconnu" // never confirmed
	Mine    = "connu"   // the owner said it is theirs
	Refused = "refusé"  // the owner said it is not theirs
)

// Device is one device seen on the home network, identified by its MAC
// address (or by its IP address when the MAC is not visible).
type Device struct {
	Key       string    `json:"key"` // MAC, or "ip:" + address
	MAC       string    `json:"mac,omitempty"`
	IP        string    `json:"ip"`
	Vendor    string    `json:"vendor,omitempty"`
	Name      string    `json:"name,omitempty"` // given by the owner
	Kind      string    `json:"kind,omitempty"` // box, pc, téléphone, caméra…
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
	Verdict   string    `json:"verdict"`
	Sources   []string  `json:"sources,omitempty"` // arp, dns, inventaire
}

// Observation is a device seen by one source.
type Observation struct {
	MAC    string
	IP     string
	Vendor string
	Kind   string
	Source string
	At     time.Time
}

// Event is one fact the home mode noticed.
type Event struct {
	At       time.Time `json:"at"`
	Kind     string    `json:"kind"` // nouvel-appareil, appareil-refusé, domaine-bloqué, faille-exploitée, port-ouvert, pc-…
	Device   string    `json:"device,omitempty"`
	Label    string    `json:"label,omitempty"` // device as shown (name or vendor + IP)
	Detail   string    `json:"detail"`
	Severity string    `json:"severity"` // info, low, medium, high, critical
}

// Registry is the list of devices, kept in a JSON file.
type Registry struct {
	mu   sync.Mutex
	path string
	devs map[string]*Device
}

// OpenRegistry reads the registry in dir (created when missing).
func OpenRegistry(dir string) (*Registry, error) {
	r := &Registry{path: filepath.Join(dir, "appareils.json"), devs: map[string]*Device{}}
	raw, err := os.ReadFile(r.path)
	if errors.Is(err, os.ErrNotExist) {
		return r, nil
	}
	if err != nil {
		return nil, err
	}
	var list []*Device
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, errors.New("home: appareils.json is unreadable")
	}
	for _, d := range list {
		if d.Key != "" {
			r.devs[d.Key] = d
		}
	}
	return r, nil
}

// keyOf identifies a device: its MAC when visible, else its address.
func keyOf(o Observation) string {
	if m := normMAC(o.MAC); m != "" {
		return m
	}
	return "ip:" + o.IP
}

func normMAC(m string) string {
	hw, err := net.ParseMAC(strings.TrimSpace(m))
	if err != nil || len(hw) != 6 || hw.String() == "00:00:00:00:00:00" || hw[0]&1 == 1 {
		return ""
	}
	return hw.String()
}

// Private reports whether ip is a home network address (RFC 1918, link
// local or IPv6 unique local). Everything else is ignored by the home mode.
func Private(ip string) bool {
	a := net.ParseIP(ip)
	return a != nil && (a.IsPrivate() || a.IsLinkLocalUnicast()) && !a.IsLoopback()
}

// Observe records what the sources saw and returns the events: a device
// never seen before, or a device the owner refused that came back.
func (r *Registry) Observe(obs []Observation, now time.Time) []Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	var ev []Event
	for _, o := range obs {
		if !Private(o.IP) {
			continue
		}
		k := keyOf(o)
		// An address alone (seen by the DNS filter) that a device with a
		// MAC holds now: that device.
		if strings.HasPrefix(k, "ip:") {
			var best *Device
			for _, d := range r.devs {
				if d.MAC != "" && d.IP == o.IP && (best == nil || d.LastSeen.After(best.LastSeen)) {
					best = d
				}
			}
			if best != nil {
				k = best.Key
			}
		}
		// A device first known by its address alone, now seen with its
		// MAC: the same device, keep its history.
		if mk := normMAC(o.MAC); mk != "" {
			if old, ok := r.devs["ip:"+o.IP]; ok {
				delete(r.devs, "ip:"+o.IP)
				old.Key, old.MAC = mk, mk
				if _, dup := r.devs[mk]; !dup {
					r.devs[mk] = old
				}
			}
		}
		at := o.At
		if at.IsZero() {
			at = now
		}
		d, ok := r.devs[k]
		if !ok {
			d = &Device{Key: k, MAC: normMAC(o.MAC), IP: o.IP, FirstSeen: at, Verdict: Unknown}
			r.devs[k] = d
			ev = append(ev, Event{At: at, Kind: "nouvel-appareil", Device: k, Detail: "un appareil jamais vu s'est connecté au réseau", Severity: "medium"})
		} else if d.Verdict == Refused && at.Sub(d.LastSeen) > 10*time.Minute {
			ev = append(ev, Event{At: at, Kind: "appareil-refusé", Device: k, Detail: "un appareil que vous avez déclaré inconnu est de nouveau connecté", Severity: "high"})
		}
		d.IP, d.LastSeen = o.IP, at
		if o.Vendor != "" {
			d.Vendor = o.Vendor
		}
		if o.Kind != "" && d.Kind == "" {
			d.Kind = o.Kind
		}
		if o.Source != "" && !contains(d.Sources, o.Source) {
			d.Sources = append(d.Sources, o.Source)
			sort.Strings(d.Sources)
		}
	}
	for i := range ev {
		ev[i].Label = labelOf(r.devs[ev[i].Device])
	}
	return ev
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func labelOf(d *Device) string {
	if d == nil {
		return ""
	}
	if d.Name != "" {
		return d.Name + " (" + d.IP + ")"
	}
	if d.Vendor != "" {
		return d.Vendor + " (" + d.IP + ")"
	}
	return "appareil " + d.IP
}

// Label names the device the way the owner reads it.
func (r *Registry) Label(key string) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return labelOf(r.devs[key])
}

// ByIP finds the device that has this address now.
func (r *Registry) ByIP(ip string) (Device, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var best *Device
	for _, d := range r.devs {
		if d.IP == ip && (best == nil || d.LastSeen.After(best.LastSeen)) {
			best = d
		}
	}
	if best == nil {
		return Device{}, false
	}
	return *best, true
}

// List returns the devices, the most recently seen first.
func (r *Registry) List() []Device {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]Device, 0, len(r.devs))
	for _, d := range r.devs {
		out = append(out, *d)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].LastSeen.After(out[j].LastSeen) })
	return out
}

// ErrNoDevice: no device has this key.
var ErrNoDevice = errors.New("appareil inconnu de GHOST")

// Set records the owner's verdict and, optionally, a name and a kind.
func (r *Registry) Set(key, verdict, name, kind string) error {
	if verdict != Mine && verdict != Refused && verdict != Unknown {
		return errors.New("verdict attendu : connu, refusé ou inconnu")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	d, ok := r.devs[key]
	if !ok {
		return ErrNoDevice
	}
	d.Verdict = verdict
	if name = strings.TrimSpace(name); name != "" {
		if r := []rune(name); len(r) > 60 {
			name = string(r[:60])
		}
		d.Name = name
	}
	if kind = strings.TrimSpace(kind); kind != "" && len(kind) <= 30 {
		d.Kind = kind
	}
	return nil
}

// Save writes the registry (atomically).
func (r *Registry) Save() error {
	r.mu.Lock()
	list := make([]*Device, 0, len(r.devs))
	for _, d := range r.devs {
		list = append(list, d)
	}
	r.mu.Unlock()
	sort.Slice(list, func(i, j int) bool { return list[i].Key < list[j].Key })
	b, _ := json.MarshalIndent(list, "", " ")
	return writeAtomic(r.path, b)
}

func writeAtomic(path string, b []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".part"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// ReadARP reads the kernel's neighbour table (/proc/net/arp on Linux): the
// devices this machine exchanged with recently. No packet is sent.
func ReadARP(rd io.Reader, at time.Time) []Observation {
	var out []Observation
	sc := bufio.NewScanner(io.LimitReader(rd, 1<<20))
	first := true
	for sc.Scan() {
		if first {
			first = false
			continue
		}
		f := strings.Fields(sc.Text())
		// IP address, HW type, Flags, HW address, Mask, Device
		if len(f) < 4 || f[2] == "0x0" {
			continue
		}
		if normMAC(f[3]) == "" || !Private(f[0]) {
			continue
		}
		out = append(out, Observation{IP: f[0], MAC: f[3], Source: "arp", At: at})
	}
	return out
}
