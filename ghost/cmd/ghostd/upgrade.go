// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/ctl"
	"github.com/SamGhosted/SENTINEL/ghost/internal/upgrade"
)

// upgradeLog is the append-only journal of schema migrations, written
// before each step while the daemon is stopped; the daemon's ledger is
// verified after each step and never rewritten.
const upgradeLog = "upgrade.log"

func upgradeJournal(data string) upgrade.Journal {
	return func(kind string, d map[string]string) error {
		f, err := os.OpenFile(filepath.Join(data, upgradeLog), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600) // #nosec G304 -- GHOST's own data directory
		if err != nil {
			return err
		}
		b, _ := json.Marshal(map[string]any{"at": time.Now().UTC(), "kind": kind, "data": d})
		if _, err := f.Write(append(b, '\n')); err != nil {
			_ = f.Close()
			return err
		}
		if err := f.Sync(); err != nil {
			_ = f.Close()
			return err
		}
		return f.Close()
	}
}

func verifyLedger(data string) error {
	if _, err := os.Stat(filepath.Join(data, "ledger")); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	v, err := ctl.VerifyDir(filepath.Join(data, "ledger"), filepath.Join(data, "ledger-pub.pem"))
	if err != nil {
		return err
	}
	if !v.Valid {
		return errors.New("ledger does not verify: " + v.Error)
	}
	return nil
}

// cmdUpgrade: ghostd upgrade status|migrate [-to N] (daemon stopped).
func cmdUpgrade(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		return exitUsage
	}
	fl := newFlags("upgrade "+args[0], stderr)
	data := fl.String("data", envOr("GHOST_DATA_DIR", ".ghost-dev"), "data directory (daemon stopped)")
	to := fl.Int("to", upgrade.Current(), "target schema version (lower = rollback)")
	if fl.Parse(args[1:]) != nil || fl.NArg() != 0 {
		return exitUsage
	}
	switch args[0] {
	case "status":
		v, err := upgrade.Version(*data)
		if err != nil {
			fmt.Fprintln(stderr, "error:", err)
			return 1
		}
		co, err := upgrade.ReadContinuity(*data)
		if err != nil {
			fmt.Fprintln(stderr, "error:", err)
			return 1
		}
		fmt.Fprintf(stdout, "schéma des données %d, binaire %d; RPO %d h, RTO %d h\n", v, upgrade.Current(), co.RPOHours, co.RTOHours)
		return exitOK
	case "migrate":
		if err := verifyLedger(*data); err != nil {
			fmt.Fprintln(stderr, "error: nothing done:", err)
			return 1
		}
		steps, err := upgrade.Migrate(upgrade.Config{Dir: *data, Journal: upgradeJournal(*data), Now: time.Now, Verify: verifyLedger}, *to)
		for _, s := range steps {
			st := "fait"
			if s.RolledBack {
				st = "annulé : " + s.Error
			}
			fmt.Fprintln(stdout, strconv.Itoa(s.From)+" → "+strconv.Itoa(s.To)+" "+s.Title+" : "+st)
		}
		if err != nil {
			fmt.Fprintln(stderr, "error:", err)
			return 1
		}
		return exitOK
	}
	return exitUsage
}
