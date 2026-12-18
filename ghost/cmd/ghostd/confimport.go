// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package main

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/confaudit"
)

// cmdConfimport wraps an equipment configuration backup (RouterOS export,
// pfSense config.xml, Cisco running-config, FortiGate configuration,
// nginx.conf, postgresql.conf + pg_hba.conf) into a collector export, for
// "ghostd confaudit" (evolution E23, docs/ghost/AUDIT-EQUIPEMENTS.md). The
// file is read only; nothing is sent to the equipment.
//
//	ghostd confimport -platform P -host NAME -in CONFIG[,CONFIG2] [-out EXPORT.json]
func cmdConfimport(args []string, stdout, stderr io.Writer) int {
	fs := newFlags("confimport", stderr)
	platform := fs.String("platform", "", strings.Join(confaudit.DevicePlatforms, ", "))
	host := fs.String("host", "", "equipment name")
	in := fs.String("in", "", "configuration file(s), comma-separated (postgresql.conf,pg_hba.conf)")
	out := fs.String("out", "", "write the export to this `file`")
	if fs.Parse(args) != nil || *platform == "" || *host == "" || *in == "" {
		fs.Usage()
		return exitUsage
	}
	var b strings.Builder
	for _, f := range strings.Split(*in, ",") {
		f = strings.TrimSpace(f)
		st, err := os.Stat(f)
		if err != nil {
			return fail(stderr, err)
		}
		if st.Size() > confaudit.MaxConfigBytes {
			return fail(stderr, errors.New(f+": configuration too large"))
		}
		raw, err := os.ReadFile(f) // #nosec G304 -- operator-given backup file, read only
		if err != nil {
			return fail(stderr, err)
		}
		b.Write(raw)
		b.WriteByte('\n')
	}
	e, err := confaudit.ImportConfig(*platform, *host, b.String(), time.Now())
	if err != nil {
		return fail(stderr, err)
	}
	j, _ := json.MarshalIndent(e, "", "  ")
	return writeOut(*out, string(j)+"\n", stdout, stderr)
}
