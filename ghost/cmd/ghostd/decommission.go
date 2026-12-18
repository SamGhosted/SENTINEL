// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/ctl"
)

// decommissionMarker is written into the data directory before any secret
// is removed (fail closed): it records what was archived and how long the
// ledger must be kept. The ledger itself is never removed by this command.
const decommissionMarker = "DECOMMISSIONED.json"

type decommissionRecord struct {
	Schema      string            `json:"schema"`
	Instance    string            `json:"instance"`
	At          time.Time         `json:"at"`
	RetainUntil time.Time         `json:"retain_until"`
	Ledger      ctl.VerifyResult  `json:"ledger"`
	Archive     map[string]string `json:"archive_sha256"`
	Removed     []string          `json:"secrets_removed"`
}

// isSecret names the data-directory files that hold private material.
func isSecret(rel string) bool {
	base := filepath.Base(rel)
	return strings.HasSuffix(base, ".key") || base == "vault.json" ||
		strings.Contains(base, "credential") || strings.Contains(base, "token")
}

// cmdDecommission retires a stopped instance: verify the ledger, archive the
// ledger and public material with a SHA-256 manifest, record the decision,
// then overwrite and remove private keys and secrets. Nothing happens without
// -confirm equal to -instance.
func cmdDecommission(args []string, stdout, stderr io.Writer) int {
	fl := newFlags("decommission", stderr)
	data := fl.String("data", envOr("GHOST_DATA_DIR", ".ghost-dev"), "data directory (daemon stopped)")
	instance := fl.String("instance", "", "instance name")
	confirm := fl.String("confirm", "", "repeat the instance name to remove secrets")
	out := fl.String("out", "", "archive directory (must not exist)")
	retain := fl.Int("retain-days", 365*5, "ledger retention in days")
	if fl.Parse(args) != nil || fl.NArg() != 0 || *instance == "" || *out == "" || *retain < 1 {
		return exitUsage
	}
	rec, err := decommission(*data, *instance, *confirm, *out, *retain, time.Now().UTC())
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	b, _ := json.MarshalIndent(rec, "", "  ")
	fmt.Fprintln(stdout, string(b))
	return exitOK
}

func decommission(data, instance, confirm, out string, retainDays int, now time.Time) (*decommissionRecord, error) {
	if _, err := os.Stat(filepath.Join(data, decommissionMarker)); err == nil {
		return nil, errors.New("instance already decommissioned")
	}
	v, err := ctl.VerifyDir(filepath.Join(data, "ledger"), filepath.Join(data, "ledger-pub.pem"))
	if err != nil || !v.Valid {
		return nil, fmt.Errorf("ledger verification failed, nothing done: %v %s", err, v.Error)
	}
	if _, err := os.Stat(out); err == nil {
		return nil, errors.New("archive directory already exists")
	}
	root, err := os.OpenRoot(data)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	var files, secrets []string
	err = fs.WalkDir(root.FS(), ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		if isSecret(p) {
			secrets = append(secrets, p)
		} else {
			files = append(files, p)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(files)
	sort.Strings(secrets)
	rec := &decommissionRecord{Schema: "ghost.decommission.v1", Instance: instance, At: now,
		RetainUntil: now.AddDate(0, 0, retainDays), Ledger: v, Archive: map[string]string{}}
	if err := os.MkdirAll(out, 0o700); err != nil {
		return nil, err
	}
	dst, err := os.OpenRoot(out)
	if err != nil {
		return nil, err
	}
	defer dst.Close()
	for _, p := range files {
		b, err := root.ReadFile(p)
		if err != nil {
			return nil, err
		}
		if err := dst.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			return nil, err
		}
		if err := dst.WriteFile(p, b, 0o600); err != nil {
			return nil, err
		}
		s := sha256.Sum256(b)
		rec.Archive[p] = hex.EncodeToString(s[:])
	}
	if confirm != instance {
		rec.Removed = nil
		return rec, writeRecord(out, rec) // dry run: archive only
	}
	rec.Removed = secrets
	// Record first (fail closed), then remove.
	if err := writeRecord(out, rec); err != nil {
		return nil, err
	}
	if err := writeRecord(data, rec); err != nil {
		return nil, err
	}
	for _, p := range secrets {
		if err := wipe(root, p); err != nil {
			return nil, fmt.Errorf("remove %s: %w", p, err)
		}
	}
	return rec, nil
}

func writeRecord(dir string, rec *decommissionRecord) error {
	b, _ := json.MarshalIndent(rec, "", "  ")
	return os.WriteFile(filepath.Join(dir, decommissionMarker), b, 0o600)
}

// wipe overwrites a file with zeros before removing it. On journaling or
// copy-on-write file systems this is best effort; full-disk encryption with
// key destruction remains the reference (docs/ghost/rapports/B36.md).
func wipe(root *os.Root, p string) error {
	st, err := root.Stat(p)
	if err != nil {
		return err
	}
	f, err := root.OpenFile(p, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	_, werr := f.Write(make([]byte, st.Size()))
	serr := f.Sync()
	cerr := f.Close()
	if err := errors.Join(werr, serr, cerr); err != nil {
		return err
	}
	return root.Remove(p)
}
