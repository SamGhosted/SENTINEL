// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package inventory

import "github.com/SamGhosted/SENTINEL/ghost/internal/netmap"

func netmapMap() netmap.Map {
	return netmap.Map{Format: "ghost.netmap.v1", Devices: []netmap.Device{{
		Address: "10.66.0.30", State: "up", Type: netmap.TypeWebServer, TypeConfidence: netmap.ConfProbable,
		Services: []netmap.Service{{Port: 80, Protocol: "tcp", Service: "http", Confidence: netmap.ConfConfirmed}},
	}}}
}
