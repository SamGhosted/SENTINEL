// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//go:build unix

package audit

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// noFollow makes opens inside the ledger directory refuse symbolic links, so
// a planted link cannot redirect ledger writes or reads to another file.
const noFollow = syscall.O_NOFOLLOW

// lockDir takes an exclusive advisory lock so two processes cannot fork the
// hash chain by appending to the same ledger.
func lockDir(dir string) (func(), error) {
	f, err := os.OpenFile(filepath.Join(dir, lockFile), os.O_CREATE|os.O_RDWR|noFollow, 0o600) // #nosec G304 -- fixed name
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		holder := lockHolder(f)
		_ = f.Close()
		return nil, fmt.Errorf("audit: ledger %s is in use by another process%s: %w", dir, holder, err)
	}
	// The holder's process number, to say who holds the ledger when a second
	// program is started (lab correction C20). Not part of the ledger.
	if err := f.Truncate(0); err == nil {
		_, _ = f.WriteAt([]byte(strconv.Itoa(os.Getpid())+"\n"), 0)
	}
	return func() { _ = f.Close() }, nil
}

// lockHolder describes the process named in the lock file, if any.
func lockHolder(f *os.File) string {
	b := make([]byte, 32)
	n, _ := f.ReadAt(b, 0)
	pid, err := strconv.Atoi(strings.TrimSpace(string(b[:n])))
	if err != nil || pid <= 0 {
		return ""
	}
	cmd, _ := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	name := strings.Fields(strings.ReplaceAll(string(cmd), "\x00", " "))
	if len(name) > 0 {
		return fmt.Sprintf(" (process %d: %s; stop it first, e.g. kill -INT %d or systemctl stop)", pid, filepath.Base(name[0]), pid)
	}
	return fmt.Sprintf(" (process %d)", pid)
}
