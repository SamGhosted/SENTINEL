// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package inventory

import (
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/netmap"
)

// netmapType maps a netmap device type to an inventory type.
func netmapType(t string) string {
	switch t {
	case netmap.TypeNetworkEquipment:
		return TypeRouter
	case netmap.TypePrinter:
		return TypePrinter
	case netmap.TypeWindowsHost:
		return TypeWorkstation
	case netmap.TypeWebServer, netmap.TypeMailServer, netmap.TypeDatabase, netmap.TypeFileTransfer, netmap.TypeRemoteAccess, netmap.TypeGeneralServer:
		return TypeServer
	}
	return TypeUnknown
}

func netmapConfidence(c string) string {
	switch c {
	case netmap.ConfConfirmed:
		return Confirmed
	case netmap.ConfProbable:
		return Probable
	}
	return Theoretical
}

// FromNetmap feeds a parsed network map into the inventory as discovery
// observations (E2): every device and its services, at confidence Probable
// unless the service confirmed itself. seen is the map's time.
func (inv *Inventory) FromNetmap(m netmap.Map, seen time.Time) {
	for _, d := range m.Devices {
		var svcs []Service
		for _, s := range d.Services {
			svcs = append(svcs, Service{Port: s.Port, Protocol: s.Protocol, Name: s.Service, Version: s.Version, Source: "discovery"})
		}
		os := ""
		if len(d.OSHints) > 0 {
			os = d.OSHints[0].OS
		}
		inv.Apply(Observation{
			Source: "discovery", Seen: seen, Addresses: []string{d.Address},
			Type: netmapType(d.Type), OS: os, Confidence: netmapConfidence(d.TypeConfidence),
			Services: svcs,
		})
	}
}
