// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package home

import (
	"fmt"
	"time"
)

// Posture is the state of one computer, read by the GHOST agent installed
// on it (cmd/ghost-agent posture) and sent to the console over the agent's
// mutual TLS. Read-only: reading it changes nothing on the computer.
type Posture struct {
	Agent          string    `json:"agent"` // set by the console from the certificate
	Host           string    `json:"host"`
	OS             string    `json:"os"`
	At             time.Time `json:"at"`
	IPs            []string  `json:"ips,omitempty"`
	MACs           []string  `json:"macs,omitempty"`
	Antivirus      string    `json:"antivirus,omitempty"` // product name
	AntivirusOn    *bool     `json:"antivirus_on,omitempty"`
	SignaturesAge  int       `json:"signatures_age_days,omitempty"` // -1 unknown
	Firewall       *bool     `json:"firewall_on,omitempty"`
	UpdatesPending int       `json:"updates_pending"` // -1 unknown
	RemoteDesktop  *bool     `json:"remote_desktop,omitempty"`
	FailedLogons   int       `json:"failed_logons_24h"`
	Admins         []string  `json:"admins,omitempty"`
	Startup        []string  `json:"startup,omitempty"` // programs started with the session
	DiskEncrypted  *bool     `json:"disk_encrypted,omitempty"`
}

// Protected reports whether antivirus and firewall are both on (nil when
// unknown).
func (p Posture) Protected() *bool {
	if p.AntivirusOn == nil || p.Firewall == nil {
		return nil
	}
	v := *p.AntivirusOn && *p.Firewall
	return &v
}

// Diff compares a new posture with the previous one of the same computer
// and returns the events: protection turned off, a new administrator, a new
// program started with the session, many failed logons, remote desktop
// opened. The first posture only reports what is wrong now.
func Diff(prev *Posture, cur Posture, device string) []Event {
	var ev []Event
	add := func(kind, detail, sev string) {
		ev = append(ev, Event{At: cur.At, Kind: kind, Device: device, Label: cur.Host, Detail: detail, Severity: sev})
	}
	off := func(p *bool) bool { return p != nil && !*p }
	wasOn := func(get func(Posture) *bool) bool {
		return prev == nil || !off(get(*prev))
	}
	if off(cur.AntivirusOn) && wasOn(func(p Posture) *bool { return p.AntivirusOn }) {
		name := cur.Antivirus
		if name == "" {
			name = "l'antivirus"
		}
		add("pc-antivirus-coupé", name+" est désactivé sur "+cur.Host, "high")
	}
	if off(cur.Firewall) && wasOn(func(p Posture) *bool { return p.Firewall }) {
		add("pc-pare-feu-coupé", "le pare-feu est désactivé sur "+cur.Host, "high")
	}
	if cur.RemoteDesktop != nil && *cur.RemoteDesktop && (prev == nil || prev.RemoteDesktop == nil || !*prev.RemoteDesktop) {
		add("pc-bureau-à-distance", "le bureau à distance est ouvert sur "+cur.Host, "medium")
	}
	if cur.FailedLogons >= 10 {
		add("pc-connexions-échouées", fmt.Sprintf("%d connexions refusées en 24 h sur %s", cur.FailedLogons, cur.Host), "high")
	}
	if cur.SignaturesAge > 7 {
		add("pc-antivirus-périmé", fmt.Sprintf("les signatures de l'antivirus ont %d jours sur %s", cur.SignaturesAge, cur.Host), "medium")
	}
	if prev != nil {
		for _, a := range cur.Admins {
			if !contains(prev.Admins, a) {
				add("pc-nouvel-administrateur", "nouveau compte administrateur « "+a+" » sur "+cur.Host, "high")
			}
		}
		for _, s := range cur.Startup {
			if !contains(prev.Startup, s) {
				add("pc-nouveau-démarrage", "nouveau programme lancé au démarrage sur "+cur.Host+" : "+s, "medium")
			}
		}
	}
	return ev
}
