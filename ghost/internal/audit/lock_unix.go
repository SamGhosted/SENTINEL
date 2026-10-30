//go:build unix

package audit

import (
	"fmt"
	"os"
	"path/filepath"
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
		_ = f.Close()
		return nil, fmt.Errorf("audit: ledger %s is in use by another process: %w", dir, err)
	}
	return func() { _ = f.Close() }, nil
}
