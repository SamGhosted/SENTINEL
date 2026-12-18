// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package inventory

import (
	"encoding/json"
	"time"
)

// exportShape is the part of a collector export the inventory reads.
type exportShape struct {
	Platform string `json:"platform"`
	Host     string `json:"host"`
	Identity struct {
		MachineID string   `json:"machine_id"`
		Addresses []string `json:"addresses"`
	} `json:"identity"`
	CollectedAt string `json:"collected_at"`
	Data        struct {
		Software []struct {
			Name string `json:"name"`
		} `json:"software"`
		Packages *struct {
			Items []struct {
				Name string `json:"name"`
			} `json:"items"`
		} `json:"packages"`
	} `json:"data"`
}

// osForPlatform gives a coarse OS family from a collector platform.
func osForPlatform(p string) string {
	switch p {
	case "linux":
		return "Linux"
	case "windows":
		return "Windows"
	case "ad":
		return "Windows (Active Directory)"
	}
	return ""
}

// FromExport feeds a collector export (collect-linux/windows/ad) into the
// inventory as a confirmed, authenticated observation (E2): machine-id,
// addresses, hostname and installed software.
func (inv *Inventory) FromExport(raw []byte) string {
	var e exportShape
	if json.Unmarshal(raw, &e) != nil || e.Host == "" {
		return ""
	}
	seen, err := time.Parse(time.RFC3339, e.CollectedAt)
	if err != nil {
		seen = time.Now().UTC()
	}
	var sw []string
	for _, s := range e.Data.Software {
		if s.Name != "" {
			sw = append(sw, s.Name)
		}
	}
	if e.Data.Packages != nil {
		for _, p := range e.Data.Packages.Items {
			if p.Name != "" {
				sw = append(sw, p.Name)
			}
		}
	}
	typ := TypeServer
	if e.Platform == "windows" {
		typ = TypeWorkstation
	}
	return inv.Apply(Observation{
		Source: "collector", Seen: seen, MachineID: e.Identity.MachineID,
		Addresses: e.Identity.Addresses, Hostname: e.Host, OS: osForPlatform(e.Platform),
		Type: typ, Confidence: Confirmed, Software: sw,
	})
}
