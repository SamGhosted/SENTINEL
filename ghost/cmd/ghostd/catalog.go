// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/inventory"
)

// cmdCatalog: the unified asset catalogue (B4).
//
//	ghostd catalog health  -inventory FILE [-format json]
//	ghostd catalog correct -inventory FILE -device ID -field owner|criticality|environment|alias|merge -value V -by NAME
func cmdCatalog(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		return exitUsage
	}
	fl := newFlags("catalog "+args[0], stderr)
	data := fl.String("data", "/var/lib/ghost", "data directory (journal)")
	invPath := fl.String("inventory", "", "inventory file")
	format := fl.String("format", "text", "text or json")
	dev := fl.String("device", "", "device id")
	field := fl.String("field", "", "owner, criticality, environment, alias or merge")
	value := fl.String("value", "", "new value (merge: the other device id)")
	by := fl.String("by", envOr("GHOST_OPERATOR", ""), "who corrects")
	key := fl.String("key", envOr("GHOST_SIGNING_KEY_FILE", ""), "journal signing key file")
	if fl.Parse(args[1:]) != nil || fl.NArg() != 0 || *invPath == "" {
		return exitUsage
	}
	inv, err := inventory.Load(*invPath)
	if err != nil {
		return fail(stderr, err)
	}
	switch args[0] {
	case "health":
		h := inv.Health(inventory.HealthConfig{Now: time.Now().UTC()})
		if *format == "json" {
			b, _ := json.MarshalIndent(h, "", "  ")
			fmt.Fprintln(stdout, string(b))
			return exitOK
		}
		fmt.Fprintf(stdout, "%d actifs : %d %% rapprochés, %d %% inconnus, %d %% silencieux\n", h.Devices,
			inventory.Rate(h.Reconciled, h.Devices), inventory.Rate(h.Unknown, h.Devices), inventory.Rate(h.Silent, h.Devices))
		for _, a := range h.Alerts {
			fmt.Fprintf(stdout, "  [%s] %s%s : %s\n", a.Kind, a.Device, a.Source, a.Detail)
		}
		return exitOK
	case "correct":
		if *dev == "" || *field == "" || *by == "" {
			return exitUsage
		}
		led, _, err := openHostAuditLedger(*data, *key, false)
		if err != nil {
			return fail(stderr, fmt.Errorf("journal unavailable, nothing changed: %w", err))
		}
		defer led.Close()
		j := func(kind string, d map[string]string) error {
			_, err := led.Append(context.Background(), audit.Event{Time: time.Now().UTC(), Actor: *by, Kind: kind, Data: d})
			return err
		}
		if err := inv.Correct(*dev, *field, *value, *by, time.Now().UTC(), j); err != nil {
			return fail(stderr, err)
		}
		if err := inv.Save(*invPath); err != nil {
			return fail(stderr, err)
		}
		fmt.Fprintln(stdout, "correction journalisée et appliquée")
		return exitOK
	}
	return exitUsage
}
