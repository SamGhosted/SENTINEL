//go:build !windows

package wininv

// Collect takes the inventory (Windows only).
func Collect() (Inventory, error) { return Inventory{}, ErrUnsupported }
