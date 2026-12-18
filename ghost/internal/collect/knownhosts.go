// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package collect

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"

	"golang.org/x/crypto/ssh"
)

// KnownHosts records the SSH host key first seen for each host and refuses a
// later connection whose key differs (a possible interception). First use is
// trusted and logged: GHOST only ever reads configuration, and the operator
// declared the host, but a changed key after that is a real warning.
//
// Stored as fingerprints (SHA-256 of the key), never the key material in a
// form that could be replayed. Thread-safe.
type KnownHosts struct {
	path string
	mu   sync.Mutex
	m    map[string]string // host -> "sha256:..."
	// OnFirstSee is called the first time a host key is recorded (for a log).
	OnFirstSee func(host, fingerprint string)
}

// LoadKnownHosts opens (or starts) a known-hosts store at path.
func LoadKnownHosts(path string) (*KnownHosts, error) {
	kh := &KnownHosts{path: path, m: map[string]string{}}
	raw, err := os.ReadFile(path) // #nosec G304 -- GHOST's own file
	if err != nil {
		if os.IsNotExist(err) {
			return kh, nil
		}
		return nil, err
	}
	if err := json.Unmarshal(raw, &kh.m); err != nil {
		return nil, err
	}
	return kh, nil
}

// Fingerprint is the SHA-256 fingerprint of a host key, base64 (OpenSSH form).
func Fingerprint(key ssh.PublicKey) string {
	sum := sha256.Sum256(key.Marshal())
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

// Callback returns an ssh.HostKeyCallback with trust-on-first-use.
func (kh *KnownHosts) Callback() ssh.HostKeyCallback {
	return func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		host, _, err := net.SplitHostPort(hostname)
		if err != nil {
			host = hostname
		}
		fp := Fingerprint(key)
		kh.mu.Lock()
		defer kh.mu.Unlock()
		if seen, ok := kh.m[host]; ok {
			if seen != fp {
				return fmt.Errorf("ssh: host key for %s changed (was %s, now %s): possible interception, refused", host, seen, fp)
			}
			return nil
		}
		kh.m[host] = fp
		if kh.OnFirstSee != nil {
			kh.OnFirstSee(host, fp)
		}
		return kh.save()
	}
}

func (kh *KnownHosts) save() error {
	if kh.path == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(kh.path), 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(kh.m, "", " ")
	if err != nil {
		return err
	}
	tmp := kh.path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, kh.path)
}
