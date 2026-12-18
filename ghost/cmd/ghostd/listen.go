// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package main

import (
	"context"
	"fmt"
	"io"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/inventory"
	"github.com/SamGhosted/SENTINEL/ghost/internal/oui"
	"github.com/SamGhosted/SENTINEL/ghost/internal/passivenet"
)

// cmdListen learns the machines of the local segment by listening only
// (ARP, DHCP, mDNS, LLDP; E3) and merges them into the inventory. It sends
// nothing. The start is journaled before the socket opens (fail closed).
func cmdListen(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := newFlags("listen", stderr)
	iface := fs.String("iface", "", "network interface to listen on (required)")
	dur := fs.Duration("duration", 5*time.Minute, "how long to listen (at most 24h)")
	invPath := fs.String("inventory", "", "inventory file to merge into (required)")
	operator := fs.String("operator", "", "auditor running the listening (required)")
	data := fs.String("data", envOr("GHOST_DATA_DIR", ".ghost-dev"), "directory for the journal")
	key := fs.String("key", envOr("GHOST_SIGNING_KEY_FILE", ""), "journal signing key `file`")
	if fs.Parse(args) != nil || *iface == "" || *invPath == "" || *operator == "" || *dur <= 0 || *dur > 24*time.Hour {
		fs.Usage()
		return exitUsage
	}
	inv, err := inventory.Load(*invPath)
	if err != nil {
		return fail(stderr, err)
	}
	led, _, err := openHostAuditLedger(*data, *key, false)
	if err != nil {
		return fail(stderr, fmt.Errorf("journal unavailable, nothing heard: %w", err))
	}
	defer led.Close()
	if _, err := led.Append(ctx, audit.Event{Time: time.Now().UTC(), Actor: *operator, Kind: "listen.start",
		Data: map[string]string{"iface": *iface, "duration": dur.String()}}); err != nil {
		return fail(stderr, fmt.Errorf("journal unavailable, nothing heard: %w", err))
	}
	start := time.Now()
	frames, obs, lerr := passivenet.Listen(ctx, *iface, *dur, oui.Default())
	before := len(inv.Devices)
	for _, o := range obs {
		inv.Apply(o)
	}
	data2 := map[string]string{"iface": *iface, "summary": passivenet.Summary(frames, len(obs), time.Since(start)),
		"new_devices": fmt.Sprint(len(inv.Devices) - before)}
	if lerr != nil {
		data2["error"] = lerr.Error()
	}
	if _, err := led.Append(ctx, audit.Event{Time: time.Now().UTC(), Actor: *operator, Kind: "listen.done", Data: data2}); err != nil {
		return fail(stderr, err)
	}
	if lerr != nil {
		return fail(stderr, lerr)
	}
	if err := inv.Save(*invPath); err != nil {
		return fail(stderr, err)
	}
	fmt.Fprintf(stdout, "écoute passive sur %s : %s ; %d nouvelle(s) machine(s) dans l'inventaire\n", *iface, data2["summary"], len(inv.Devices)-before)
	return exitOK
}
