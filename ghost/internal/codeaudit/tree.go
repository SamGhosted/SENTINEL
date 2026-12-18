// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package codeaudit is the source code audit (evolution E24,
// docs/ghost/AUDIT-CODE.md). The code under review is read, never built
// nor executed: rules work on syntax trees (Go) and on source text (other
// languages), dependencies are matched against OSV, secrets are looked for
// in the files and in the Git history. Results of tools run by the client
// can be imported as SARIF.
package codeaudit

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// Limits of a tree.
const (
	MaxFileBytes  = 2 << 20
	MaxFiles      = 200000
	MaxTreeBytes  = 2 << 30
	maxArchiveEnt = 200000
)

// skipDirs are never walked for code rules (dependencies and tool state).
var skipDirs = map[string]bool{".git": true, "node_modules": true, "vendor": true, ".venv": true, "venv": true, "__pycache__": true,
	"dist": true, "build": true, "target": true, "bin": true, "obj": true, ".idea": true, ".vscode": true}

// File is one source file of the tree.
type File struct {
	Path string // slash-separated, relative to the root
	Lang string
	Data []byte
}

// langOf names a file's language ("" when not reviewed).
func langOf(name string) string {
	base := filepath.Base(name)
	switch {
	case base == "Dockerfile" || strings.HasPrefix(base, "Dockerfile.") || strings.HasSuffix(base, ".dockerfile"):
		return "dockerfile"
	}
	switch strings.ToLower(filepath.Ext(name)) {
	case ".go":
		return "go"
	case ".py":
		return "python"
	case ".js", ".jsx", ".mjs", ".cjs":
		return "javascript"
	case ".ts", ".tsx":
		return "typescript"
	case ".php", ".phtml":
		return "php"
	case ".java":
		return "java"
	case ".cs":
		return "csharp"
	case ".yaml", ".yml":
		return "yaml"
	case ".env", ".ini", ".cfg", ".conf", ".properties", ".json", ".xml", ".toml":
		return "config"
	}
	if strings.HasPrefix(base, ".env") {
		return "config"
	}
	return ""
}

// Walk reads the reviewable files of root. Symbolic links are not
// followed; oversized files are counted, never silently dropped.
func Walk(root string) (files []File, skipped []string, err error) {
	var total int64
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if p != root && skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		lang := langOf(d.Name())
		if lang == "" {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if info.Size() > MaxFileBytes {
			skipped = append(skipped, rel+" (too large)")
			return nil
		}
		total += info.Size()
		if len(files) >= MaxFiles || total > MaxTreeBytes {
			return errors.New("codeaudit: tree too large")
		}
		b, err := os.ReadFile(p) // #nosec G304 G122 -- walking the tree under review, read only
		if err != nil {
			return err
		}
		files = append(files, File{Path: rel, Lang: lang, Data: b})
		return nil
	})
	return files, skipped, err
}

// Extract unpacks a .zip, .tar or .tar.gz archive into dir (which must be
// empty). Entries escaping dir, links and special files are refused; sizes
// are bounded. Nothing in the archive is executed.
func Extract(archive, dir string) error {
	f, err := os.Open(archive) // #nosec G304 -- operator-given archive
	if err != nil {
		return err
	}
	defer f.Close()
	if ents, _ := os.ReadDir(dir); len(ents) > 0 {
		return errors.New("codeaudit: extraction directory not empty")
	}
	var total int64
	write := func(name string, r io.Reader, size int64) error {
		clean := filepath.Clean(filepath.FromSlash(name))
		if clean == "." || filepath.IsAbs(clean) || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
			return fmt.Errorf("codeaudit: archive entry %q escapes the directory", name)
		}
		if size > MaxFileBytes*8 {
			return nil
		}
		total += size
		if total > MaxTreeBytes {
			return errors.New("codeaudit: archive too large")
		}
		dst := filepath.Join(dir, clean)
		if err := os.MkdirAll(filepath.Dir(dst), 0o750); err != nil {
			return err
		}
		out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600) // #nosec G304 -- path checked above
		if err != nil {
			return err
		}
		_, err = io.Copy(out, io.LimitReader(r, size))
		if cerr := out.Close(); err == nil {
			err = cerr
		}
		return err
	}
	lower := strings.ToLower(archive)
	if strings.HasSuffix(lower, ".zip") {
		st, err := f.Stat()
		if err != nil {
			return err
		}
		zr, err := zip.NewReader(f, st.Size())
		if err != nil {
			return err
		}
		if len(zr.File) > maxArchiveEnt {
			return errors.New("codeaudit: too many archive entries")
		}
		for _, e := range zr.File {
			if e.FileInfo().IsDir() {
				continue
			}
			if !e.Mode().IsRegular() {
				return fmt.Errorf("codeaudit: archive entry %q is not a regular file", e.Name)
			}
			rc, err := e.Open()
			if err != nil {
				return err
			}
			err = write(e.Name, rc, int64(e.UncompressedSize64)) // #nosec G115 -- bounded by write
			_ = rc.Close()
			if err != nil {
				return err
			}
		}
		return nil
	}
	var r io.Reader = f
	if strings.HasSuffix(lower, ".gz") || strings.HasSuffix(lower, ".tgz") {
		gz, err := gzip.NewReader(f)
		if err != nil {
			return err
		}
		defer gz.Close()
		r = gz
	} else if !strings.HasSuffix(lower, ".tar") {
		return errors.New("codeaudit: archive must be .zip, .tar, .tar.gz or .tgz")
	}
	tr := tar.NewReader(r)
	for n := 0; ; n++ {
		h, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if n > maxArchiveEnt {
			return errors.New("codeaudit: too many archive entries")
		}
		switch h.Typeflag {
		case tar.TypeDir, tar.TypeXGlobalHeader:
			continue
		case tar.TypeReg:
			if err := write(h.Name, tr, h.Size); err != nil {
				return err
			}
		default:
			return fmt.Errorf("codeaudit: archive entry %q is not a regular file", h.Name)
		}
	}
}
