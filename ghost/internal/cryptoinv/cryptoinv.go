// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package cryptoinv inventories the cryptography in use (B32,
// crypto-agility): which algorithms each asset relies on, which are
// deprecated today, which a large quantum computer would break, and a rough
// cost of migrating them. It describes; it deploys nothing, and recommends
// only mechanisms already standardised (NIST FIPS 203/204/205, the hybrid
// TLS key exchange X25519MLKEM768). Its estimates are to be reviewed by a
// cryptographer before any commitment to a client.
package cryptoinv

import (
	"bufio"
	"bytes"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/SamGhosted/SENTINEL/ghost/internal/trust"
)

// Status of an algorithm.
type Status string

const (
	Broken     Status = "broken"       // no longer protects (MD5, SHA-1 signatures, DES, RC4, RSA < 2048)
	Quantum    Status = "quantum"      // sound today, broken by a large quantum computer (RSA, ECDSA, ECDH, Ed25519)
	Acceptable Status = "acceptable"   // symmetric and hashes of adequate size
	PostQuant  Status = "post_quantum" // standardised post-quantum or hybrid
)

// Effort of migrating one usage.
type Effort string

const (
	Low    Effort = "low"    // configuration or automated renewal (ACME, TLS settings)
	Medium Effort = "medium" // certificate re-issued by hand, key rotated
	High   Effort = "high"   // code to change, data to re-encrypt or re-sign
)

// Usage is one place an algorithm is used.
type Usage struct {
	Asset     string `json:"asset"`
	Where     string `json:"where"` // endpoint, file:line
	Kind      string `json:"kind"`  // tls, certificate, code
	Algorithm string `json:"algorithm"`
	Status    Status `json:"status"`
	Effort    Effort `json:"effort"`
}

// FromCerts turns certificate inventory entries into usages (asset: the
// host of the location, or the file).
func FromCerts(cs []trust.CertInfo) []Usage {
	var out []Usage
	for _, c := range cs {
		if c.Error != "" || c.Fingerprint == "" {
			continue
		}
		asset := c.Endpoint
		if h, _, err := net.SplitHostPort(asset); err == nil && !strings.HasPrefix(asset, "file:") {
			asset = h
		}
		renew := Medium
		if !c.SelfSigned && c.NotAfter.Sub(c.NotBefore).Hours() <= 100*24 {
			renew = Low // short-lived: issued by automation
		}
		out = append(out, Usage{asset, c.Endpoint, "certificate", "key " + c.Key, keyStatus(c.Key), renew})
		out = append(out, Usage{asset, c.Endpoint, "certificate", "signature " + c.Signature, sigStatus(c.Signature), renew})
		if c.TLSVersion != "" {
			st := Quantum
			if c.PQHybrid != nil && *c.PQHybrid {
				st = PostQuant
			}
			if c.TLSVersion != "TLS 1.3" && c.TLSVersion != "TLS 1.2" {
				st = Broken
			}
			out = append(out, Usage{asset, c.Endpoint, "tls", c.TLSVersion + " key exchange", st, Low})
		}
	}
	return out
}

func keyStatus(k string) Status {
	switch {
	case strings.HasPrefix(k, "RSA-"):
		if n, err := strconv.Atoi(strings.TrimPrefix(k, "RSA-")); err != nil || n < 2048 {
			return Broken
		}
		return Quantum
	case strings.HasPrefix(k, "ECDSA"), k == "Ed25519":
		return Quantum
	case strings.HasPrefix(k, "ML-DSA"), strings.HasPrefix(k, "SLH-DSA"):
		return PostQuant
	}
	return Quantum
}

func sigStatus(s string) Status {
	u := strings.ToUpper(s)
	if strings.Contains(u, "MD5") || strings.Contains(u, "SHA1") {
		return Broken
	}
	if strings.Contains(u, "ML-DSA") || strings.Contains(u, "SLH-DSA") {
		return PostQuant
	}
	return Quantum
}

type codeRule struct {
	re     *regexp.Regexp
	alg    string
	status Status
}

var codeRules = []codeRule{
	{regexp.MustCompile(`"crypto/md5"|hashlib\.md5|createHash\(\s*['"]md5|MessageDigest\.getInstance\(\s*"MD5|\bMD5\.Create\(`), "MD5", Broken},
	{regexp.MustCompile(`"crypto/sha1"|hashlib\.sha1|createHash\(\s*['"]sha1|MessageDigest\.getInstance\(\s*"SHA-?1|\bSHA1\.Create\(`), "SHA-1", Broken},
	{regexp.MustCompile(`"crypto/des"|Cipher\.getInstance\(\s*"(DES|DESede)|createCipheriv\(\s*['"]des|\bDES\.new\(`), "DES / 3DES", Broken},
	{regexp.MustCompile(`"crypto/rc4"|\bARC4\.new\(|Cipher\.getInstance\(\s*"RC4|createCipheriv\(\s*['"]rc4`), "RC4", Broken},
	{regexp.MustCompile(`"crypto/rsa"|\brsa\.generate_private_key\(|KeyPairGenerator\.getInstance\(\s*"RSA|generateKeyPairSync\(\s*['"]rsa`), "RSA", Quantum},
	{regexp.MustCompile(`"crypto/ecdsa"|"crypto/ecdh"|\bec\.generate_private_key\(|KeyPairGenerator\.getInstance\(\s*"EC|generateKeyPairSync\(\s*['"]ec`), "ECDSA / ECDH", Quantum},
	{regexp.MustCompile(`"crypto/ed25519"|Ed25519PrivateKey|generateKeyPairSync\(\s*['"]ed25519`), "Ed25519", Quantum},
	{regexp.MustCompile(`"crypto/mlkem"|"crypto/mldsa"|ML-KEM|ML-DSA`), "ML-KEM / ML-DSA", PostQuant},
}

var codeExt = map[string]bool{".go": true, ".py": true, ".js": true, ".ts": true, ".java": true, ".cs": true, ".mjs": true, ".cjs": true}

// FromCode scans source files under dir (asset: the given name). Each
// algorithm counts once per file, at its first line.
func FromCode(dir, asset string) ([]Usage, error) {
	var out []Usage
	n := 0
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	err = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "node_modules", "vendor", ".venv", "dist", "build":
				return filepath.SkipDir
			}
			return nil
		}
		if !codeExt[strings.ToLower(filepath.Ext(path))] || !d.Type().IsRegular() {
			return nil
		}
		if n++; n > 50000 {
			return filepath.SkipAll
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return nil
		}
		raw, err := root.ReadFile(rel) // confined to dir: no symbolic link escapes it
		if err != nil || len(raw) > 2<<20 {
			return nil
		}
		seen := map[string]bool{}
		sc := bufio.NewScanner(bytes.NewReader(raw))
		sc.Buffer(make([]byte, 64<<10), 1<<20)
		for line := 1; sc.Scan(); line++ {
			for _, r := range codeRules {
				if !seen[r.alg] && r.re.Match(sc.Bytes()) {
					seen[r.alg] = true
					out = append(out, Usage{asset, filepath.ToSlash(rel) + ":" + strconv.Itoa(line), "code", r.alg, r.status, High})
				}
			}
		}
		return nil
	})
	return out, err
}

// Asset is the report of one asset.
type Asset struct {
	Asset   string         `json:"asset"`
	Usages  []Usage        `json:"usages"`
	Counts  map[Status]int `json:"counts"`
	Cost    int            `json:"migration_cost"` // relative points: low 1, medium 3, high 8, per usage to migrate
	Summary string         `json:"summary"`
}

// Report groups usages by asset, the costliest first.
func Report(us []Usage) []Asset {
	by := map[string]*Asset{}
	for _, u := range us {
		a := by[u.Asset]
		if a == nil {
			a = &Asset{Asset: u.Asset, Counts: map[Status]int{}}
			by[u.Asset] = a
		}
		a.Usages = append(a.Usages, u)
		a.Counts[u.Status]++
		if u.Status == Broken || u.Status == Quantum {
			a.Cost += map[Effort]int{Low: 1, Medium: 3, High: 8}[u.Effort]
		}
	}
	var out []Asset
	for _, a := range by {
		switch {
		case a.Counts[Broken] > 0:
			a.Summary = "algorithmes déjà cassés à remplacer en priorité, puis migration post-quantique"
		case a.Counts[Quantum] > 0:
			a.Summary = "sûr aujourd'hui ; à migrer vers les mécanismes post-quantiques normalisés (FIPS 203/204/205, TLS hybride)"
		default:
			a.Summary = "rien à migrer dans ce qui a été observé"
		}
		out = append(out, *a)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Cost != out[j].Cost {
			return out[i].Cost > out[j].Cost
		}
		return out[i].Asset < out[j].Asset
	})
	return out
}
