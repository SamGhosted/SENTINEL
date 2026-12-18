// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package inventory is GHOST's central record of the equipment it knows about
// (E3): one device per machine, merged from every source (network discovery,
// SSH/SNMP/WinRM collection, a hypervisor's API, an agent), each field
// keeping its source, date and confidence, with a history of what changed.
// It is the backbone of the network map and of continuous monitoring.
package inventory

import (
	"sort"
	"strings"
	"time"
)

// DeviceType is the kind of equipment.
const (
	TypeRouter      = "router"
	TypeSwitch      = "switch"
	TypeFirewall    = "firewall"
	TypeServer      = "server"
	TypeWorkstation = "workstation"
	TypePrinter     = "printer"
	TypeHypervisor  = "hypervisor"
	TypeVM          = "vm"
	TypeIoT         = "iot"
	TypeUnknown     = "unknown"
)

// Confidence of a value.
const (
	Confirmed   = "confirmed" // read with an authenticated access
	Probable    = "probable"  // inferred from a banner or a port
	Theoretical = "theoretical"
)

// Field is one observed value with where it came from.
type Field struct {
	Value      string    `json:"value"`
	Source     string    `json:"source"` // discovery, ssh, snmp, winrm, hypervisor, agent
	Confidence string    `json:"confidence"`
	Seen       time.Time `json:"seen"`
}

// prefer reports whether a is a better value than b (higher confidence, else
// more recent). An authenticated read always beats an inferred one.
func (a Field) prefer(b Field) bool {
	rank := map[string]int{Confirmed: 3, Probable: 2, Theoretical: 1, "": 0}
	if rank[a.Confidence] != rank[b.Confidence] {
		return rank[a.Confidence] > rank[b.Confidence]
	}
	return a.Seen.After(b.Seen)
}

// Service is one network service of a device.
type Service struct {
	Port     int    `json:"port"`
	Protocol string `json:"protocol"`
	Name     string `json:"name,omitempty"`
	Product  string `json:"product,omitempty"`
	Version  string `json:"version,omitempty"`
	Source   string `json:"source"`
	// LastSeen is the last observation of this service: an old service is
	// told apart from one seen by the latest scan.
	LastSeen time.Time `json:"last_seen,omitempty"`
}

// Device is one machine.
type Device struct {
	// ID is a stable identifier: the hashed machine-id when known, else the
	// first MAC, else the first IP. It survives an address change.
	ID        string    `json:"id"`
	Type      Field     `json:"type"`
	Hostname  Field     `json:"hostname,omitempty"`
	OS        Field     `json:"os,omitempty"`
	Vendor    Field     `json:"vendor,omitempty"` // hardware vendor / NIC OUI
	Model     Field     `json:"model,omitempty"`
	Firmware  Field     `json:"firmware,omitempty"`
	MachineID string    `json:"machine_id,omitempty"` // hashed
	Addresses []string  `json:"addresses"`
	MACs      []string  `json:"macs,omitempty"`
	Services  []Service `json:"services,omitempty"`
	Software  []string  `json:"software,omitempty"`
	// Hosts are the IDs of the VMs this device (a hypervisor) runs.
	Hosts []string `json:"hosts,omitempty"`
	// HostedBy is the ID of the hypervisor running this VM.
	HostedBy  string    `json:"hosted_by,omitempty"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
	Present   bool      `json:"present"` // seen at the most recent collection

	// Catalogue (B4): what a person declares, and how sure GHOST is that
	// the observations really are this one machine.
	Aliases     []string             `json:"aliases,omitempty"`
	Owner       string               `json:"owner,omitempty"`
	Criticality string               `json:"criticality,omitempty"` // low, medium, high, critical
	Environment string               `json:"environment,omitempty"` // production, staging, test, lab
	Sources     map[string]time.Time `json:"sources,omitempty"`     // source -> last observation
	// Match is the confidence of the reconciliation: confirmed (same
	// machine-id), probable (same MAC or same host name), theoretical
	// (address only).
	Match string `json:"match,omitempty"`
}

// Change is one recorded difference on a device.
type Change struct {
	At     time.Time `json:"at"`
	Device string    `json:"device"`
	What   string    `json:"what"`
	From   string    `json:"from,omitempty"`
	To     string    `json:"to,omitempty"`
}

// Inventory is the whole record.
type Inventory struct {
	Devices map[string]*Device `json:"devices"`
	History []Change           `json:"history"`
}

// New returns an empty inventory.
func New() *Inventory { return &Inventory{Devices: map[string]*Device{}} }

// setField updates dst with f when f is better, recording a change on the
// device if the chosen value differs.
func (inv *Inventory) setField(devID, what string, dst *Field, f Field) {
	if f.Value == "" {
		return
	}
	if dst.Value != "" && !f.prefer(*dst) {
		return
	}
	if dst.Value != "" && dst.Value != f.Value {
		inv.History = append(inv.History, Change{At: f.Seen, Device: devID, What: what, From: dst.Value, To: f.Value})
	}
	*dst = f
}

// Observation is what one source reports about one machine.
type Observation struct {
	Source     string
	Seen       time.Time
	MachineID  string // hashed, "" if unknown
	Addresses  []string
	MACs       []string
	Type       string
	Hostname   string
	OS         string
	Vendor     string
	Model      string
	Firmware   string
	Confidence string
	Services   []Service
	Software   []string
	HostedBy   string
	Hosts      []string
}

// identity returns the stable key for an observation.
func identity(o Observation) string {
	if o.MachineID != "" {
		return "mid:" + o.MachineID
	}
	if len(o.MACs) > 0 {
		return "mac:" + strings.ToLower(o.MACs[0])
	}
	if len(o.Addresses) > 0 {
		return "ip:" + o.Addresses[0]
	}
	return ""
}

// Apply merges an observation into the inventory and returns the device ID,
// or "" when the observation carries no identity.
func (inv *Inventory) Apply(o Observation) string {
	id := identity(o)
	if id == "" {
		return ""
	}
	// An observation that newly learns a machine-id reconciles an earlier
	// device keyed by MAC or IP.
	// Likewise an observation keyed by MAC absorbs an earlier device known
	// only by one of its addresses.
	var alts []string
	switch {
	case o.MachineID != "":
		alts = append(macKeys(o.MACs), ipKeys(o.Addresses)...)
	case len(o.MACs) > 0:
		alts = ipKeys(o.Addresses)
	}
	for _, alt := range alts {
		if d, ok := inv.Devices[alt]; ok && d.ID != id {
			inv.merge(id, d)
			delete(inv.Devices, alt)
		}
	}
	// An address-only observation of a new address whose host name is
	// already known is the same machine with a new address, not a new
	// asset (B4: an IP change creates no false asset).
	byName := false
	if strings.HasPrefix(id, "ip:") && inv.Devices[id] == nil && o.Hostname != "" {
		if d := inv.byHostname(o.Hostname); d != nil {
			byName = true
			id = d.ID
			inv.History = append(inv.History, Change{At: o.Seen, Device: id, What: "address", To: strings.Join(o.Addresses, ",")})
		}
	}
	d := inv.Devices[id]
	if d == nil {
		d = &Device{ID: id, FirstSeen: o.Seen}
		inv.Devices[id] = d
	}
	if d.Sources == nil {
		d.Sources = map[string]time.Time{}
	}
	if o.Source != "" && o.Seen.After(d.Sources[o.Source]) {
		d.Sources[o.Source] = o.Seen
	}
	d.Match = matchOf(d, byName)
	if o.MachineID != "" {
		d.MachineID = o.MachineID
	}
	conf := o.Confidence
	if conf == "" {
		conf = Probable
	}
	f := func(v string) Field { return Field{Value: v, Source: o.Source, Confidence: conf, Seen: o.Seen} }
	inv.setField(id, "type", &d.Type, f(o.Type))
	inv.setField(id, "hostname", &d.Hostname, f(o.Hostname))
	inv.setField(id, "os", &d.OS, f(o.OS))
	inv.setField(id, "vendor", &d.Vendor, f(o.Vendor))
	inv.setField(id, "model", &d.Model, f(o.Model))
	inv.setField(id, "firmware", &d.Firmware, f(o.Firmware))
	d.Addresses = union(d.Addresses, o.Addresses)
	d.MACs = union(d.MACs, lower(o.MACs))
	d.Software = union(d.Software, o.Software)
	seen := make([]Service, len(o.Services))
	for i, sv := range o.Services {
		if sv.LastSeen.IsZero() {
			sv.LastSeen = o.Seen
		}
		seen[i] = sv
	}
	d.Services = mergeServices(d.Services, seen)
	if o.HostedBy != "" {
		d.HostedBy = o.HostedBy
	}
	d.Hosts = union(d.Hosts, o.Hosts)
	if o.Seen.After(d.LastSeen) {
		d.LastSeen = o.Seen
	}
	d.Present = true
	return id
}

// byHostname finds the device with this host name or alias, if exactly one.
func (inv *Inventory) byHostname(h string) *Device {
	h = strings.ToLower(strings.TrimSuffix(h, "."))
	var found *Device
	for _, d := range inv.Devices {
		names := append([]string{d.Hostname.Value}, d.Aliases...)
		for _, n := range names {
			if n != "" && strings.ToLower(strings.TrimSuffix(n, ".")) == h {
				if found != nil && found != d {
					return nil // ambiguous: do not guess
				}
				found = d
			}
		}
	}
	return found
}

func matchOf(d *Device, byName bool) string {
	rank := map[string]int{Confirmed: 3, Probable: 2, Theoretical: 1, "": 0}
	m := Theoretical
	switch {
	case d.MachineID != "":
		m = Confirmed
	case len(d.MACs) > 0 || byName:
		m = Probable
	}
	if rank[d.Match] > rank[m] {
		return d.Match
	}
	return m
}

// merge folds an old device (keyed differently) into the device with newID.
func (inv *Inventory) merge(newID string, old *Device) {
	d := inv.Devices[newID]
	if d == nil {
		d = &Device{ID: newID, FirstSeen: old.FirstSeen}
		inv.Devices[newID] = d
	}
	d.Addresses = union(d.Addresses, old.Addresses)
	d.MACs = union(d.MACs, old.MACs)
	d.Aliases = union(d.Aliases, old.Aliases)
	if d.Owner == "" {
		d.Owner, d.Criticality, d.Environment = old.Owner, old.Criticality, old.Environment
	}
	for src, t := range old.Sources {
		if d.Sources == nil {
			d.Sources = map[string]time.Time{}
		}
		if t.After(d.Sources[src]) {
			d.Sources[src] = t
		}
	}
	d.Software = union(d.Software, old.Software)
	d.Services = mergeServices(d.Services, old.Services)
	if old.FirstSeen.Before(d.FirstSeen) || d.FirstSeen.IsZero() {
		d.FirstSeen = old.FirstSeen
	}
	for _, f := range []struct {
		dst *Field
		src Field
		w   string
	}{{&d.Type, old.Type, "type"}, {&d.Hostname, old.Hostname, "hostname"}, {&d.OS, old.OS, "os"}} {
		inv.setField(newID, f.w, f.dst, f.src)
	}
}

// MarkAbsent flags every device not seen since cutoff as no longer present
// and records it; the device stays in the inventory (history).
func (inv *Inventory) MarkAbsent(cutoff time.Time) {
	for _, d := range inv.Devices {
		if d.Present && d.LastSeen.Before(cutoff) {
			d.Present = false
			inv.History = append(inv.History, Change{At: cutoff, Device: d.ID, What: "present", From: "true", To: "false"})
		}
	}
}

// List returns the devices sorted by first address then ID.
func (inv *Inventory) List() []*Device {
	out := make([]*Device, 0, len(inv.Devices))
	for _, d := range inv.Devices {
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool {
		ai, aj := firstAddr(out[i]), firstAddr(out[j])
		if ai != aj {
			return ai < aj
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func firstAddr(d *Device) string {
	if len(d.Addresses) > 0 {
		return d.Addresses[0]
	}
	return ""
}

func macKeys(macs []string) []string {
	out := make([]string, 0, len(macs))
	for _, m := range macs {
		out = append(out, "mac:"+strings.ToLower(m))
	}
	return out
}
func ipKeys(ips []string) []string {
	out := make([]string, 0, len(ips))
	for _, ip := range ips {
		out = append(out, "ip:"+ip)
	}
	return out
}

func union(a, b []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, x := range append(append([]string{}, a...), b...) {
		if x != "" && !seen[x] {
			seen[x] = true
			out = append(out, x)
		}
	}
	sort.Strings(out)
	return out
}

func lower(s []string) []string {
	out := make([]string, len(s))
	for i, x := range s {
		out[i] = strings.ToLower(x)
	}
	return out
}

func mergeServices(a, b []Service) []Service {
	key := func(s Service) string { return s.Protocol + "/" + itoa(s.Port) }
	m := map[string]Service{}
	for _, s := range a {
		m[key(s)] = s
	}
	for _, s := range b {
		cur, ok := m[key(s)]
		switch {
		case !ok:
			m[key(s)] = s
		case s.LastSeen.After(cur.LastSeen) || s.Product != "" && cur.Product == "":
			if cur.LastSeen.After(s.LastSeen) {
				s.LastSeen = cur.LastSeen
			}
			if s.Product == "" {
				s.Product, s.Version = cur.Product, cur.Version
			}
			m[key(s)] = s
		}
	}
	out := make([]Service, 0, len(m))
	for _, s := range m {
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Port < out[j].Port })
	return out
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
