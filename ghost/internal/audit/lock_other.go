//go:build !unix

package audit

// lockDir is a no-op where flock is unavailable: on these platforms the
// caller must guarantee a single writer process.
func lockDir(string) (func(), error) { return func() {}, nil }
