// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//go:build !windows

package homeagent

import (
	"bufio"
	"context"
	"os"
	"os/exec"
	"strings"

	"github.com/SamGhosted/SENTINEL/ghost/internal/home"
)

func active(ctx context.Context, unit string) bool {
	return exec.CommandContext(ctx, "systemctl", "is-active", "--quiet", unit).Run() == nil // #nosec G204 -- fixed unit names
}

// collectOS reads what Linux tells without privilege; the rest stays
// unknown rather than guessed.
func collectOS(ctx context.Context, p *home.Posture) {
	if b, err := os.ReadFile("/etc/os-release"); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if v, ok := strings.CutPrefix(l, "PRETTY_NAME="); ok {
				p.OS = strings.Trim(v, "\"")
			}
		}
	}
	if active(ctx, "clamav-daemon") {
		on := true
		p.Antivirus, p.AntivirusOn = "ClamAV", &on
	}
	for _, u := range []string{"ufw", "firewalld", "nftables"} {
		if active(ctx, u) {
			on := true
			p.Firewall = &on
			break
		}
	}
	rd := active(ctx, "xrdp")
	p.RemoteDesktop = &rd
	if f, err := os.Open("/etc/group"); err == nil {
		defer f.Close()
		s := bufio.NewScanner(f)
		for s.Scan() {
			x := strings.Split(s.Text(), ":")
			if len(x) == 4 && (x[0] == "sudo" || x[0] == "wheel") && x[3] != "" {
				p.Admins = append(p.Admins, strings.Split(x[3], ",")...)
			}
		}
	}
	if out, err := exec.CommandContext(ctx, "lsblk", "-rno", "TYPE").Output(); err == nil {
		enc := strings.Contains(string(out), "crypt")
		p.DiskEncrypted = &enc
	}
}

func fixOS(context.Context, string) error { return ErrNoFix }
