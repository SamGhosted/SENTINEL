// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/ctl"
	"github.com/SamGhosted/SENTINEL/ghost/internal/integrity"
	"github.com/SamGhosted/SENTINEL/ghost/internal/isolation"
)

// selfcheckItem is one verification of the installation.
type selfcheckItem struct {
	name  string
	fatal bool // a failure stops the start (exit 1); otherwise a warning
	err   error
}

// cmdSelfcheck verifies, before "serve" starts (the systemd unit runs it as
// ExecStartPre), what an installation needs and an operator gets wrong most
// often: the data directory and its rights, the engine isolation, the
// signing key file's rights, world.json readable, the clock. It reads only;
// it never creates or changes anything. Exit 0: start; 1: do not start.
// Audit AUD-13.
func cmdSelfcheck(_ context.Context, args []string, stdout, stderr io.Writer) int {
	fs := newFlags("selfcheck", stderr)
	data := fs.String("data", envOr("GHOST_DATA_DIR", ".ghost-dev"), "data directory")
	key := fs.String("key", os.Getenv("GHOST_SIGNING_KEY_FILE"), "signing key `file` (default DATA/dev-signing.key)")
	unit := fs.String("unit", "", "systemd unit file to check for hardening (E7), e.g. /etc/systemd/system/ghost@.service")
	cert := fs.String("cert", "", "console TLS certificate (PEM) to check for expiry")
	manifest := fs.String("manifest", "", "signed release manifest: the installed programs are compared to it")
	manifestKey := fs.String("manifest-key", "", "release public key (PEM) of the manifest")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	items := selfcheck(*data, *key, isolation.Available, time.Now)
	items = append(items, hardeningChecks(*unit, *cert, *manifest, *manifestKey, time.Now())...)
	failed := false
	for _, it := range items {
		switch {
		case it.err == nil:
			fmt.Fprintf(stdout, "ok      %s\n", it.name)
		case it.fatal:
			failed = true
			fmt.Fprintf(stdout, "FAILED  %s: %v\n", it.name, it.err)
		default:
			fmt.Fprintf(stdout, "warning %s: %v\n", it.name, it.err)
		}
	}
	if failed {
		fmt.Fprintln(stderr, "selfcheck: the instance must not start until the failures above are fixed (docs/ghost/DEPLOIEMENT.md)")
		return 1
	}
	return 0
}

func selfcheck(data, key string, isoAvailable func() bool, now func() time.Time) []selfcheckItem {
	var out []selfcheckItem
	add := func(name string, fatal bool, err error) { out = append(out, selfcheckItem{name, fatal, err}) }

	// Data directory: exists, is a directory, private to the service user.
	st, err := os.Stat(data)
	switch {
	case err != nil:
		add("data directory "+data, true, err)
	case !st.IsDir():
		add("data directory "+data, true, errors.New("not a directory"))
	case runtime.GOOS != "windows" && st.Mode().Perm()&0o077 != 0:
		add("data directory "+data, true, fmt.Errorf("mode %v: readable by others; chmod 0700", st.Mode().Perm()))
	default:
		probe := filepath.Join(data, ".selfcheck")
		if err := os.WriteFile(probe, nil, 0o600); err != nil {
			add("data directory "+data, true, fmt.Errorf("not writable: %w", err))
		} else {
			_ = os.Remove(probe)
			add("data directory "+data, true, nil)
		}
	}

	// Engine isolation: the promise of the product (ISOLATION.md).
	switch {
	case runtime.GOOS != "linux":
		add("engine isolation", false, errors.New("only available on Linux: the engines would run without network isolation"))
	case !isoAvailable():
		add("engine isolation", true, errors.New("namespaces cannot be created (missing CAP_SYS_ADMIN, CAP_NET_ADMIN, CAP_SYS_CHROOT, or user namespaces disabled): see DEPLOIEMENT.md §8"))
	default:
		add("engine isolation", true, nil)
	}

	// Signing key: absent is fine (created at first start), but never
	// readable by others.
	if key == "" {
		key = filepath.Join(data, "dev-signing.key")
	}
	if kst, err := os.Stat(key); err == nil { // #nosec G703 -- the operator's own signing-key path (-key, or the -data default): read-only stat of their own file on their own machine
		if runtime.GOOS != "windows" && kst.Mode().Perm()&0o077 != 0 {
			add("signing key "+key, true, fmt.Errorf("mode %v: readable by others; chmod 0600", kst.Mode().Perm()))
		} else {
			add("signing key "+key, true, nil)
		}
	} else if errors.Is(err, os.ErrNotExist) {
		add("signing key "+key, false, errors.New("absent: it will be created at the first start; back it up separately"))
	} else {
		add("signing key "+key, true, err)
	}

	// world.json: absent means every request refused (a warning); present
	// but invalid stops the start.
	wp := filepath.Join(data, ctl.WorldFile)
	if _, err := os.Stat(wp); errors.Is(err, os.ErrNotExist) {
		add(ctl.WorldFile, false, errors.New("absent: no asset is in scope, every request will be refused"))
	} else if _, err := ctl.LoadWorld(wp); err != nil {
		add(ctl.WorldFile, true, err)
	} else {
		add(ctl.WorldFile, true, nil)
	}

	// Clock: mandates, proofs and certificates depend on it.
	if y := now().UTC().Year(); y < 2026 || y > 2100 {
		add("system clock", true, fmt.Errorf("year %d: the clock is wrong (mandates and proofs would be misjudged)", y))
	} else {
		add("system clock", true, nil)
	}

	// Instance integrity (E20): if a fingerprint manifest was recorded at
	// install time, every recorded file must still match. A changed binary or
	// policy world is a possible compromise and stops the start. Absent is
	// fine: integrity recording is opt-in ("ghostd integrity record").
	mp := filepath.Join(data, integrity.ManifestFile)
	if _, err := os.Stat(mp); errors.Is(err, os.ErrNotExist) {
		add("instance integrity", false, errors.New("no fingerprint recorded: run \"ghostd integrity record\" after install to detect later tampering"))
	} else if m, err := integrity.Load(mp); err != nil {
		add("instance integrity", true, err)
	} else if ch := m.Verify(); len(ch) > 0 {
		msg := fmt.Sprintf("%d file(s) differ from the recorded fingerprint:", len(ch))
		for _, c := range ch {
			msg += " " + c.String() + ";"
		}
		add("instance integrity", true, errors.New(msg))
	} else {
		add("instance integrity", true, nil)
	}
	return out
}
