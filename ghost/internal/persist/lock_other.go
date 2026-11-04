//go:build !unix

package persist

const noFollow = 0

// lockFile is a no-op where flock is unavailable: the caller must guarantee a
// single writer process.
func lockFile(string) (func(), error) { return func() {}, nil }
