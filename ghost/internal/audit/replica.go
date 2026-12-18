// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package audit

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// ReplicaReport says what a replication did (B35).
type ReplicaReport struct {
	Before, After uint64 // entries in the replica before and after
	Checkpoints   int
}

// Replicate brings the replica in dst up to the ledger in src without
// re-signing anything: the files are copied byte for byte into a staging
// directory, the copy is verified with keys, and it replaces dst only when
// it extends dst's history exactly (every entry dst already had is
// identical, every checkpoint dst had is still there). A primary that
// rewrote or truncated its history is refused, and the replica is kept.
func Replicate(src, dst string, keys []ed25519.PublicKey) (ReplicaReport, error) {
	if len(keys) == 0 {
		return ReplicaReport{}, errors.New("audit: replicate needs the verification keys")
	}
	ring, err := newKeyring(keys)
	if err != nil {
		return ReplicaReport{}, err
	}
	var old *state
	if _, err := os.Stat(dst); err == nil {
		if old, err = verifyDir(dst, ring, nil); err != nil {
			return ReplicaReport{}, fmt.Errorf("audit: replica does not verify, not touched: %w", err)
		}
	}
	stage := dst + ".staging"
	_ = os.RemoveAll(stage)
	if err := os.MkdirAll(stage, 0o700); err != nil {
		return ReplicaReport{}, err
	}
	defer os.RemoveAll(stage)
	ents, err := os.ReadDir(src)
	if err != nil {
		return ReplicaReport{}, err
	}
	for _, e := range ents {
		n := e.Name()
		if !e.Type().IsRegular() || !(n == checkpointsFile || strings.HasPrefix(n, segmentPrefix) && strings.HasSuffix(n, segmentSuffix)) {
			continue
		}
		if err := copyRegular(filepath.Join(src, n), filepath.Join(stage, n)); err != nil {
			return ReplicaReport{}, err
		}
	}
	nst, err := verifyDir(stage, ring, nil)
	if err != nil {
		return ReplicaReport{}, fmt.Errorf("audit: primary copy does not verify, replica kept: %w", err)
	}
	r := ReplicaReport{After: nst.count, Checkpoints: len(nst.checkpoints)}
	if old != nil {
		r.Before = old.count
		if nst.count < old.count {
			return r, invalidf("primary has %d entries, replica %d: history truncated, replica kept", nst.count, old.count)
		}
		for i, h := range old.leaves {
			if nst.leaves[i] != h {
				return r, invalidf("entry %d differs from the replica: history rewritten, replica kept", i+1)
			}
		}
		for _, c := range old.checkpoints {
			if !hasCheckpoint(nst.checkpoints, c) {
				return r, invalidf("checkpoint %d..%d missing on the primary, replica kept", c.FirstSeq, c.LastSeq)
			}
		}
	}
	prev := dst + ".previous"
	_ = os.RemoveAll(prev)
	if old != nil {
		if err := os.Rename(dst, prev); err != nil {
			return r, err
		}
	}
	if err := os.Rename(stage, dst); err != nil {
		if old != nil {
			_ = os.Rename(prev, dst)
		}
		return r, err
	}
	_ = syncDirectory(filepath.Dir(dst))
	_ = os.RemoveAll(prev)
	return r, nil
}

func copyRegular(from, to string) error {
	in, err := os.OpenFile(from, os.O_RDONLY|noFollow, 0) // #nosec G304 -- validated ledger file name
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(to, os.O_WRONLY|os.O_CREATE|os.O_EXCL|noFollow, 0o600) // #nosec G304 -- staging directory
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	if err := out.Sync(); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}
