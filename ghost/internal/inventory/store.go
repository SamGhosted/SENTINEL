// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package inventory

import (
	"encoding/json"
	"os"
	"path/filepath"
)

// Load reads an inventory from path, or returns an empty one when absent.
func Load(path string) (*Inventory, error) {
	raw, err := os.ReadFile(path) // #nosec G304 -- GHOST's own file
	if err != nil {
		if os.IsNotExist(err) {
			return New(), nil
		}
		return nil, err
	}
	inv := New()
	if err := json.Unmarshal(raw, inv); err != nil {
		return nil, err
	}
	if inv.Devices == nil {
		inv.Devices = map[string]*Device{}
	}
	return inv, nil
}

// Save writes the inventory atomically, mode 0600.
func (inv *Inventory) Save(path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	// Bound the history so the file does not grow without limit.
	const maxHistory = 5000
	if len(inv.History) > maxHistory {
		inv.History = inv.History[len(inv.History)-maxHistory:]
	}
	raw, err := json.MarshalIndent(inv, "", " ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
