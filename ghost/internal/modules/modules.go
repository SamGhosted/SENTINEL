// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package modules

import (
	"errors"
	"fmt"
	"sort"
)

// Name identifies a module.
type Name string

const (
	Red  Name = "red"
	Blue Name = "blue"
)

var (
	// ErrDisabled: the instance did not enable the module.
	ErrDisabled = errors.New("module not enabled on this instance")
	// ErrNotAvailable: the module is enabled but has no implementation in
	// this version.
	ErrNotAvailable = errors.New("module not available in this version")
	// ErrUnattributed: no module owns the engine of a request. Such a request
	// is refused: an engine outside every module would escape the grid.
	ErrUnattributed = errors.New("engine not attributed to any module")
)

// Known lists every module of this version, in a fixed order.
func Known() []Name { return []Name{Red, Blue} }

func known(m Name) bool { return m == Red || m == Blue }

// Module is the contract of an optional module.
type Module interface {
	Name() Name
	// Engines lists the engine names the module owns, used to attribute a
	// request to its module even when the module is disabled.
	Engines() []string
	// Activate checks that the module can run; it returns ErrNotAvailable
	// when there is no implementation.
	Activate() error
}

// Set is the set of enabled modules, declared by the instance administrator.
type Set struct{ on map[Name]bool }

// Default enables the red module only (the behavior before modules existed).
func Default() Set { return Set{on: map[Name]bool{Red: true}} }

// Parse builds a Set from a declared list. A nil list (nothing declared)
// selects Default; an explicit empty list enables no module (base only).
// Unknown or repeated names are refused.
func Parse(names []string) (Set, error) {
	if names == nil {
		return Default(), nil
	}
	s := Set{on: map[Name]bool{}}
	for _, n := range names {
		m := Name(n)
		if !known(m) {
			return Set{}, fmt.Errorf("modules: unknown module %q (known: red, blue)", n)
		}
		if s.on[m] {
			return Set{}, fmt.Errorf("modules: module %q declared twice", n)
		}
		s.on[m] = true
	}
	return s, nil
}

// Has reports whether m is enabled. The zero Set enables nothing.
func (s Set) Has(m Name) bool { return s.on[m] }

// Names lists the enabled modules, sorted.
func (s Set) Names() []string {
	out := []string{}
	for n, on := range s.on {
		if on {
			out = append(out, string(n))
		}
	}
	sort.Strings(out)
	return out
}

// Registry attributes engines to modules.
type Registry struct{ owner map[string]Name }

// NewRegistry records the engines of each module. The attribution must be
// unambiguous: an unknown or repeated module, an empty engine name, or an
// engine claimed twice is refused (fail closed: the last claim never wins).
func NewRegistry(mods ...Module) (Registry, error) {
	r := Registry{owner: map[string]Name{}}
	seen := map[Name]bool{}
	for _, m := range mods {
		n := m.Name()
		if !known(n) {
			return Registry{}, fmt.Errorf("modules: unknown module %q", n)
		}
		if seen[n] {
			return Registry{}, fmt.Errorf("modules: module %q registered twice", n)
		}
		seen[n] = true
		for _, e := range m.Engines() {
			if e == "" {
				return Registry{}, fmt.Errorf("modules: module %q declares an empty engine name", n)
			}
			if prev, dup := r.owner[e]; dup {
				return Registry{}, fmt.Errorf("modules: engine %q claimed by %q and %q", e, prev, n)
			}
			r.owner[e] = n
		}
	}
	return r, nil
}

// Owner returns the module that owns engine, if any.
func (r Registry) Owner(engine string) (Name, bool) {
	n, ok := r.owner[engine]
	return n, ok
}
