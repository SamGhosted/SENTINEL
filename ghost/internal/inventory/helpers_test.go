package inventory

import "github.com/SamGhosted/SENTINEL/ghost/internal/netmap"

func netmapMap() netmap.Map {
	return netmap.Map{Format: "ghost.netmap.v1", Devices: []netmap.Device{{
		Address: "10.66.0.30", State: "up", Type: netmap.TypeWebServer, TypeConfidence: netmap.ConfProbable,
		Services: []netmap.Service{{Port: 80, Protocol: "tcp", Service: "http", Confidence: netmap.ConfConfirmed}},
	}}}
}
