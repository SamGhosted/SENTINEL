// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package av is GHOST's antivirus-like function (evolution E8,
// docs/ghost/AGENT-ANALYSE.md): content rules (YARA subset), known
// malicious file digests, on-demand and scheduled scans, watched folders,
// file integrity, and reversible quarantine executed only on a signed,
// approved order.
package av

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Builtin rules: the EICAR test file (the standard way to check that an
// antivirus works, harmless by design).
const BuiltinRules = `
rule EICAR_Test_File : test {
  meta:
    description = "Fichier de test EICAR (inoffensif, sert à vérifier l'analyse)"
  strings:
    $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
  condition:
    $eicar at 0 and filesize < 128
}
`

// EICARSHA256 is the digest of the 68-byte EICAR file.
const EICARSHA256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"

// Detection is one finding of a scan.
type Detection struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
	Kind   string `json:"kind"` // rule, hash
	Name   string `json:"name"` // rule or signature name
	At     string `json:"at"`
}

// Scanner holds the signatures.
type Scanner struct {
	rules   []*Rule
	hashes  map[string]string // sha256 -> name
	MaxSize int64             // files larger are skipped (default 64 MiB)
	Now     func() time.Time
}

// NewScanner compiles the rules (the built-in ones are always added) and
// takes the digests (sha256 -> name).
func NewScanner(rules []string, hashes map[string]string) (*Scanner, error) {
	all := append([]string{BuiltinRules}, rules...)
	s := &Scanner{hashes: map[string]string{EICARSHA256: "EICAR_Test_File"}, MaxSize: 64 << 20, Now: time.Now}
	for i, src := range all {
		rs, err := Compile(src)
		if err != nil {
			return nil, fmt.Errorf("rules %d: %w", i, err)
		}
		s.rules = append(s.rules, rs...)
	}
	for h, n := range hashes {
		h = strings.ToLower(strings.TrimSpace(h))
		if len(h) == 64 {
			s.hashes[h] = n
		}
	}
	return s, nil
}

// Rules is the number of rules and digests loaded.
func (s *Scanner) Counts() (rules, hashes int) { return len(s.rules), len(s.hashes) }

// ScanBytes checks content.
func (s *Scanner) ScanBytes(path string, data []byte) []Detection {
	sum := sha256.Sum256(data)
	h := hex.EncodeToString(sum[:])
	at := s.Now().UTC().Format(time.RFC3339)
	var out []Detection
	if n, ok := s.hashes[h]; ok {
		out = append(out, Detection{Path: path, SHA256: h, Size: int64(len(data)), Kind: "hash", Name: n, At: at})
	}
	for _, r := range Match(s.rules, data) {
		out = append(out, Detection{Path: path, SHA256: h, Size: int64(len(data)), Kind: "rule", Name: r, At: at})
	}
	return out
}

// ScanFile reads and checks one regular file (links are not followed).
func (s *Scanner) ScanFile(path string) ([]Detection, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Size() > s.MaxSize {
		return nil, nil
	}
	f, err := os.Open(path) // #nosec G304 -- file under scan, read only
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, s.MaxSize+1))
	if err != nil {
		return nil, err
	}
	return s.ScanBytes(path, b), nil
}

// skipped are never walked (pseudo file systems).
var skipped = map[string]bool{"/proc": true, "/sys": true, "/dev": true, "/run": true}

// Report of a scan.
type Report struct {
	Root       string      `json:"root"`
	Started    string      `json:"started"`
	Ended      string      `json:"ended"`
	Files      int         `json:"files"`
	Skipped    int         `json:"skipped"`
	Errors     int         `json:"errors"`
	Detections []Detection `json:"detections"`
}

// ScanTree scans every regular file under root.
func (s *Scanner) ScanTree(root string, exclude []string) Report {
	r := Report{Root: root, Started: s.Now().UTC().Format(time.RFC3339), Detections: []Detection{}}
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			r.Errors++
			if d != nil && d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			if skipped[p] && p != root {
				return filepath.SkipDir
			}
			for _, x := range exclude {
				if p == x {
					return filepath.SkipDir
				}
			}
			return nil
		}
		if !d.Type().IsRegular() {
			r.Skipped++
			return nil
		}
		ds, err := s.ScanFile(p)
		if err != nil {
			r.Errors++
			return nil
		}
		r.Files++
		r.Detections = append(r.Detections, ds...)
		return nil
	})
	r.Ended = s.Now().UTC().Format(time.RFC3339)
	return r
}

// ---- file integrity ----

// FileState is a file's recorded state.
type FileState struct {
	SHA256 string      `json:"sha256"`
	Size   int64       `json:"size"`
	Mode   fs.FileMode `json:"mode"`
	MTime  time.Time   `json:"mtime"`
}

// Baseline maps paths to their states.
type Baseline map[string]FileState

// Snapshot records the files under the given paths (directories are
// walked, links are not followed).
func Snapshot(paths []string, max int64) Baseline {
	b := Baseline{}
	for _, root := range paths {
		_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !d.Type().IsRegular() {
				return nil
			}
			info, err := d.Info()
			if err != nil || info.Size() > max {
				return nil
			}
			f, err := os.Open(p) // #nosec G304 G122 -- watched file, read only
			if err != nil {
				return nil
			}
			h := sha256.New()
			_, err = io.Copy(h, f)
			_ = f.Close()
			if err != nil {
				return nil
			}
			b[p] = FileState{SHA256: hex.EncodeToString(h.Sum(nil)), Size: info.Size(), Mode: info.Mode(), MTime: info.ModTime().UTC()}
			return nil
		})
	}
	return b
}

// Change is a difference from the baseline.
type Change struct {
	Path string `json:"path"`
	What string `json:"what"` // added, removed, modified, mode
}

// Diff compares two snapshots.
func Diff(old, cur Baseline) []Change {
	var out []Change
	for p, c := range cur {
		o, ok := old[p]
		switch {
		case !ok:
			out = append(out, Change{p, "added"})
		case o.SHA256 != c.SHA256:
			out = append(out, Change{p, "modified"})
		case o.Mode != c.Mode:
			out = append(out, Change{p, "mode"})
		}
	}
	for p := range old {
		if _, ok := cur[p]; !ok {
			out = append(out, Change{p, "removed"})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}

// ---- quarantine ----

// Quarantined is a file moved away, reversibly.
type Quarantined struct {
	ID     string      `json:"id"`
	Path   string      `json:"path"`
	SHA256 string      `json:"sha256"`
	Mode   fs.FileMode `json:"mode"`
	At     string      `json:"at"`
	Order  string      `json:"order"`
}

// Quarantine moves a file into dir (mode 0700), its content made inert by
// XOR with a fixed byte so no scanner or user runs it by mistake; Restore
// puts it back unchanged.
func Quarantine(dir, path, order string, now time.Time) (Quarantined, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return Quarantined{}, err
	}
	if !st.Mode().IsRegular() {
		return Quarantined{}, errors.New("av: only a regular file can be quarantined")
	}
	b, err := os.ReadFile(path) // #nosec G304 -- file named by an approved order
	if err != nil {
		return Quarantined{}, err
	}
	sum := sha256.Sum256(b)
	q := Quarantined{ID: hex.EncodeToString(sum[:8]) + "-" + fmt.Sprint(now.UnixNano()), Path: path, SHA256: hex.EncodeToString(sum[:]), Mode: st.Mode(), At: now.UTC().Format(time.RFC3339), Order: order}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return Quarantined{}, err
	}
	for i := range b {
		b[i] ^= 0xA5
	}
	if err := os.WriteFile(filepath.Join(dir, q.ID+".bin"), b, 0o600); err != nil { // #nosec G703 -- the agent's own state or quarantine directory; ids generated by the agent
		return Quarantined{}, err
	}
	meta := fmt.Sprintf(`{"id":%q,"path":%q,"sha256":%q,"mode":%d,"at":%q,"order":%q}`, q.ID, q.Path, q.SHA256, q.Mode, q.At, q.Order)
	if err := os.WriteFile(filepath.Join(dir, q.ID+".json"), []byte(meta), 0o600); err != nil {
		return Quarantined{}, err
	}
	if err := os.Remove(path); err != nil {
		return Quarantined{}, err
	}
	return q, nil
}

// Restore puts a quarantined file back where it was (it refuses to
// overwrite an existing file) and checks its digest.
func Restore(dir string, q Quarantined) error {
	b, err := os.ReadFile(filepath.Join(dir, filepath.Base(q.ID)+".bin")) // #nosec G304 -- the agent's own state or quarantine directory; ids generated by the agent
	if err != nil {
		return err
	}
	for i := range b {
		b[i] ^= 0xA5
	}
	sum := sha256.Sum256(b)
	if hex.EncodeToString(sum[:]) != q.SHA256 {
		return errors.New("av: quarantined content altered")
	}
	f, err := os.OpenFile(q.Path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, q.Mode.Perm()) // #nosec G304 -- original path of the quarantined file
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	_ = os.Remove(filepath.Join(dir, filepath.Base(q.ID)+".bin"))
	_ = os.Remove(filepath.Join(dir, filepath.Base(q.ID)+".json"))
	return nil
}
