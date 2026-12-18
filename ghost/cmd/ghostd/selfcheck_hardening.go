// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package main

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/selfguard"
)

// unitDirectives are the hardening a GHOST systemd unit must keep (E7).
var unitDirectives = []string{"ProtectSystem=strict", "ProtectHome=yes", "PrivateTmp=yes", "PrivateDevices=yes", "UMask=0077",
	"ProtectKernelModules=yes", "ProtectKernelTunables=yes", "RestrictSUIDSGID=yes", "LockPersonality=yes"}

// hardeningChecks verify the systemd unit, the console certificate and the
// programs against the release manifest, when given. They are warnings: a
// weaker installation still starts, and says what is missing.
func hardeningChecks(unit, cert, manifest, manifestKey string, now time.Time) []selfcheckItem {
	var out []selfcheckItem
	add := func(name string, fatal bool, err error) { out = append(out, selfcheckItem{name, fatal, err}) }
	if unit != "" {
		b, err := os.ReadFile(unit) // #nosec G304 -- operator-given unit path, read only
		if err != nil {
			add("systemd unit "+unit, false, err)
		} else {
			var missing []string
			for _, d := range unitDirectives {
				if !strings.Contains(string(b), d) {
					missing = append(missing, d)
				}
			}
			if strings.Contains(string(b), "User=root") || !strings.Contains(string(b), "User=") {
				missing = append(missing, "User=ghost (never root)")
			}
			if len(missing) > 0 {
				add("systemd unit "+unit, false, fmt.Errorf("hardening missing: %s", strings.Join(missing, ", ")))
			} else {
				add("systemd unit "+unit, false, nil)
			}
		}
	}
	if cert != "" {
		b, err := os.ReadFile(cert) // #nosec G304 -- operator-given certificate path, read only
		var c *x509.Certificate
		if err == nil {
			blk, _ := pem.Decode(b)
			if blk == nil {
				err = errors.New("not a PEM certificate")
			} else {
				c, err = x509.ParseCertificate(blk.Bytes)
			}
		}
		switch {
		case err != nil:
			add("console certificate "+cert, false, err)
		case now.After(c.NotAfter):
			add("console certificate "+cert, true, fmt.Errorf("expired on %s", c.NotAfter.Format("2006-01-02")))
		case now.Add(30 * 24 * time.Hour).After(c.NotAfter):
			add("console certificate "+cert, false, fmt.Errorf("expires on %s: renew it", c.NotAfter.Format("2006-01-02")))
		default:
			add("console certificate "+cert, false, nil)
		}
	}
	if manifest != "" {
		name := "programs against the release manifest"
		raw, err := os.ReadFile(manifest) // #nosec G304 -- operator-given manifest path
		var m selfguard.Manifest
		if err == nil {
			var kb []byte
			if kb, err = os.ReadFile(manifestKey); err == nil { // #nosec G304 -- operator-given key path
				ks, perr := audit.ParsePublicKeysPEM(kb)
				if perr != nil || len(ks) == 0 {
					err = errors.New("release key: PEM public key expected")
				} else {
					m, err = selfguard.Open(raw, ks[0])
				}
			}
		}
		if err != nil {
			add(name, true, err)
		} else {
			var bad []string
			for _, f := range selfguard.Check(m) {
				if !f.OK {
					bad = append(bad, f.Path)
				}
			}
			if len(bad) > 0 {
				add(name, true, fmt.Errorf("modified or missing: %s", strings.Join(bad, ", ")))
			} else {
				add(name, true, nil)
			}
		}
	}
	return out
}
