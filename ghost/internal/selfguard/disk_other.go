//go:build !(linux || darwin || freebsd)

package selfguard

func diskSpace(string) (uint64, uint64, bool) { return 0, 0, false }
