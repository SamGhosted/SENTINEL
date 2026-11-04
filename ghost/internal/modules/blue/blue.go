// Package blue is the slot of the blue module, continuous defense (D18). It
// is not implemented: only the contract exists, and enabling the module is
// refused cleanly. No defensive capability is built here.
package blue

import "github.com/SamGhosted/SENTINEL/ghost/internal/modules"

// Module implements modules.Module.
type Module struct{}

func (Module) Name() modules.Name { return modules.Blue }

// Engines is empty: the module has no engine yet.
func (Module) Engines() []string { return nil }

// Activate always fails: there is no implementation in this version.
func (Module) Activate() error { return modules.ErrNotAvailable }
