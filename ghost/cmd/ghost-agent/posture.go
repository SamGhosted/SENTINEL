// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"log"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/av"
	"github.com/SamGhosted/SENTINEL/ghost/internal/homeagent"
)

// sendPosture reads this computer's state and sends it to the console.
func sendPosture(ctx context.Context, cfg av.Config) error {
	want, err := hex.DecodeString(strings.ToLower(strings.TrimSpace(cfg.ConsolePin)))
	if cfg.ConsoleURL == "" || err != nil || len(want) != sha256.Size {
		return errors.New("agent non enrôlé auprès d'une console (console_url, console_pin)")
	}
	cert, err := tls.LoadX509KeyPair(cfg.AgentCert, cfg.AgentKey)
	if err != nil {
		return err
	}
	client, err := pinnedClient(want, &cert)
	if err != nil {
		return err
	}
	return homeagent.Send(ctx, client, cfg.ConsoleURL, homeagent.Collect(ctx))
}

// postureLoop sends the state every 30 minutes (home mode: the console
// ignores it when the home mode is off).
func postureLoop(ctx context.Context, cfg av.Config, lg *log.Logger) {
	for {
		if err := sendPosture(ctx, cfg); err != nil {
			lg.Printf("état de protection : %v", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(30 * time.Minute):
		}
	}
}

// fixPosture journals then runs one correction asked by the owner on this
// computer (fail closed: no trace, no change).
func fixPosture(ctx context.Context, a *av.Agent, cfg av.Config, name string) error {
	what, ok := homeagent.Fixes[name]
	if !ok {
		return homeagent.Fix(ctx, name)
	}
	if _, err := a.Journal.Append(ctx, audit.Event{Time: time.Now().UTC(), Actor: "ghost-agent:" + cfg.ID, Kind: "posture.fix", Data: map[string]string{"fix": name, "what": what}}); err != nil {
		return err
	}
	if err := homeagent.Fix(ctx, name); err != nil {
		return err
	}
	if cfg.ConsoleURL != "" {
		_ = sendPosture(ctx, cfg) // the console sees the result at once
	}
	return nil
}
