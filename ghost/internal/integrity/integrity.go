// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package integrity fingerprints the files that make up a GHOST instance (the
// binary, the policy world, the collectors) so that a change to any of them is
// detected. It answers one question from E20: has this program, or the data it
// trusts, changed since it was installed? The manifest is recorded once at
// install time and verified at every start (ghostd selfcheck) and on demand.
//
// It uses only the standard library (crypto/sha256): no homemade cryptography.
package integrity

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"time"
)

// manifestVersion tags the on-disk format so a future change is detected
// rather than silently misread.
const manifestVersion = "ghost.integrity.v1"

// ManifestFile is the conventional manifest name under the data directory.
const ManifestFile = "integrity.json"

// Entry is one fingerprinted file: its path, the SHA-256 of its content and
// its size (a cheap first check and a guard against a truncated read).
type Entry struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

// Manifest is the recorded fingerprint of an instance's files.
type Manifest struct {
	Version  string    `json:"version"`
	Recorded time.Time `json:"recorded"`
	Note     string    `json:"note,omitempty"`
	Entries  []Entry   `json:"entries"`
}

// ChangeKind classifies what happened to a fingerprinted file.
type ChangeKind string

const (
	// Changed: the file still exists but its content differs.
	Changed ChangeKind = "changed"
	// Missing: the file no longer exists.
	Missing ChangeKind = "missing"
	// Unreadable: the file exists but could not be read to compare it.
	Unreadable ChangeKind = "unreadable"
)

// Change is one discrepancy found by Verify.
type Change struct {
	Path string
	Kind ChangeKind
	// Detail carries the read error for Unreadable, empty otherwise.
	Detail string
}

func (c Change) String() string {
	if c.Detail != "" {
		return fmt.Sprintf("%s: %s (%s)", c.Path, c.Kind, c.Detail)
	}
	return fmt.Sprintf("%s: %s", c.Path, c.Kind)
}

// hashFile returns the hex SHA-256 and the byte size of a file's content.
func hashFile(path string) (string, int64, error) {
	f, err := os.Open(path) // #nosec G304 -- a path the operator recorded as part of their own instance
	if err != nil {
		return "", 0, err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

// Build fingerprints the given files into a manifest. Paths are cleaned and
// sorted so the manifest is stable regardless of the order given. A file that
// cannot be read fails the whole build: you record only what you can vouch
// for. note is a free-text label (e.g. the version).
func Build(paths []string, note string, now time.Time) (Manifest, error) {
	seen := map[string]bool{}
	m := Manifest{Version: manifestVersion, Recorded: now.UTC(), Note: note}
	for _, p := range paths {
		p = filepath.Clean(p)
		if seen[p] {
			continue
		}
		seen[p] = true
		sum, size, err := hashFile(p)
		if err != nil {
			return Manifest{}, fmt.Errorf("fingerprinting %s: %w", p, err)
		}
		m.Entries = append(m.Entries, Entry{Path: p, SHA256: sum, Size: size})
	}
	sort.Slice(m.Entries, func(i, j int) bool { return m.Entries[i].Path < m.Entries[j].Path })
	return m, nil
}

// Save writes the manifest atomically with owner-only permissions (0600): it
// records what the instance should be, so it must not be world-readable.
func (m Manifest) Save(path string) error {
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil { // #nosec G306 -- owner-only by intent
		return err
	}
	return os.Rename(tmp, path)
}

// Load reads a manifest and checks its version tag.
func Load(path string) (Manifest, error) {
	b, err := os.ReadFile(path) // #nosec G304 -- the operator's own manifest path
	if err != nil {
		return Manifest{}, err
	}
	var m Manifest
	if err := json.Unmarshal(b, &m); err != nil {
		return Manifest{}, fmt.Errorf("manifest %s is not valid: %w", path, err)
	}
	if m.Version != manifestVersion {
		return Manifest{}, fmt.Errorf("manifest %s has version %q, expected %q", path, m.Version, manifestVersion)
	}
	return m, nil
}

// Verify re-fingerprints every file in the manifest and returns the changes.
// An empty slice means the instance matches what was recorded. Verify never
// changes anything.
func (m Manifest) Verify() []Change {
	var changes []Change
	for _, e := range m.Entries {
		sum, size, err := hashFile(e.Path)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				changes = append(changes, Change{Path: e.Path, Kind: Missing})
			} else {
				changes = append(changes, Change{Path: e.Path, Kind: Unreadable, Detail: err.Error()})
			}
			continue
		}
		if sum != e.SHA256 || size != e.Size {
			changes = append(changes, Change{Path: e.Path, Kind: Changed})
		}
	}
	return changes
}

// SelfPath returns the absolute, symlink-resolved path of the running
// executable, so the program can fingerprint itself.
func SelfPath() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		return resolved, nil
	}
	return exe, nil
}
