//go:build unix

package isolation

// WithModesForTest returns c restricted to the given isolation modes, tried in
// order (the default tries every mode the platform has).
func WithModesForTest(c Config, modes ...string) Config {
	c.modes = append([]string{}, modes...)
	return c
}

// The isolated modes, for the tests that force one.
const (
	ModeNetNSForTest     = modeNetNS
	ModeUserNetNSForTest = modeUserNetNS
)
