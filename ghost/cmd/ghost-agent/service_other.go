// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//go:build !windows

package main

import (
	"fmt"
	"io"
	"os"
)

func defaultConfigPath() string { return "/etc/ghost-agent/agent.json" }

// serviceCommand: the Windows service commands. On Linux the agent runs
// under systemd (deploy/), not as a Windows service.
func serviceCommand(sub, _ string, _, stderr io.Writer) int {
	fmt.Fprintf(stderr, "erreur : « %s » ne concerne que Windows ; sous Linux, utiliser le service systemd de ghost/deploy\n", sub)
	return 2
}

// secureDir creates dir, readable by its owner only.
func secureDir(dir string) error { return os.MkdirAll(dir, 0o700) } // #nosec G703 -- directory chosen by the local administrator
