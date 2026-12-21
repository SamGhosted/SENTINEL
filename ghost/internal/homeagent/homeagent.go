// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package homeagent reads the protection state of the computer the GHOST
// agent runs on (home mode, docs/ghost/MAISON.md) and sends it to the
// console. Reading changes nothing; the fixes are run by the owner on the
// computer itself, journaled first.
package homeagent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/home"
)

// Collect reads the state of this computer.
func Collect(ctx context.Context) home.Posture {
	p := home.Posture{At: time.Now().UTC(), UpdatesPending: -1, SignaturesAge: -1}
	p.Host, _ = os.Hostname()
	if ifs, err := net.Interfaces(); err == nil {
		for _, i := range ifs {
			if i.Flags&net.FlagLoopback != 0 || i.Flags&net.FlagUp == 0 {
				continue
			}
			addrs, _ := i.Addrs()
			own := false
			for _, a := range addrs {
				if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && home.Private(n.IP.String()) {
					p.IPs = append(p.IPs, n.IP.String())
					own = true
				}
			}
			if own && len(i.HardwareAddr) == 6 {
				p.MACs = append(p.MACs, i.HardwareAddr.String())
			}
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	collectOS(ctx, &p)
	return p
}

// Fixes are the corrections the owner can run on this computer.
var Fixes = map[string]string{
	"antivirus":         "réactiver la protection en temps réel de Microsoft Defender",
	"pare-feu":          "réactiver le pare-feu Windows sur tous les profils",
	"bureau-a-distance": "fermer le bureau à distance",
}

// ErrNoFix: no automatic fix on this system.
var ErrNoFix = errors.New("correction automatique disponible sous Windows seulement : suivez les étapes données par GHOST")

// Fix runs one correction (the caller journals it first).
func Fix(ctx context.Context, name string) error {
	if _, ok := Fixes[name]; !ok {
		return fmt.Errorf("correction inconnue %q (antivirus, pare-feu, bureau-a-distance)", name)
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	return fixOS(ctx, name)
}

// Send posts the state to the console's agents server (client is the
// agent's pinned mutual-TLS client).
func Send(ctx context.Context, client *http.Client, consoleURL string, p home.Posture) error {
	body, _ := json.Marshal(p)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(consoleURL, "/")+"/v1/agent/posture", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req) // #nosec G704 -- console URL from the enrollment, server pinned
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("état refusé par la console (%d) : %s", resp.StatusCode, bytes.TrimSpace(raw))
	}
	return nil
}
