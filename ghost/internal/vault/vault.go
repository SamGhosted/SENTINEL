// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package vault stores the read-only credentials an administrator confides to
// GHOST so it can collect configuration without an agent (E2): SSH, WinRM,
// SNMPv3, hypervisor and directory accounts. Each credential is encrypted at
// rest (AES-256-GCM) under a key derived from the operator's secret
// with Argon2id (golang.org/x/crypto/argon2, decision D69), and carries a scope: the networks
// or hosts it may be used against, never elsewhere. Only the component that
// collects decrypts a credential; the console web layer never does.
//
// No homemade cryptography: AES-GCM comes from the standard library, Argon2id
// from golang.org/x/crypto (CLAUDE.md). A vault written before D69 (PBKDF2,
// format v1) still opens and is rewritten with Argon2id on the spot.
package vault

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"time"

	"golang.org/x/crypto/argon2"
)

// Kind of credential.
const (
	KindSSH        = "ssh"        // password or private key
	KindWinRM      = "winrm"      // Windows remote management
	KindSNMPv3     = "snmpv3"     // authPriv
	KindHypervisor = "hypervisor" // Proxmox/vSphere/Hyper-V API token
	KindDirectory  = "directory"  // LDAP/AD read account
	KindAPIToken   = "api_token"  // generic bearer token
)

// pbkdf2Iter is the iteration count of the v1 format (read only, migrated).
const pbkdf2Iter = 600_000

// KDF parameters of the v2 format: Argon2id, RFC 9106 second recommended
// option (t=3, 64 MiB). They are stored in the file, so they can be raised
// later without breaking existing vaults.
type KDF struct {
	Name    string `json:"name"` // "argon2id"
	Time    uint32 `json:"time"`
	Memory  uint32 `json:"memory_kib"`
	Threads uint8  `json:"threads"`
}

// DefaultKDF is used for every new or migrated vault.
var DefaultKDF = KDF{Name: "argon2id", Time: 3, Memory: 64 * 1024, Threads: 4}

func (k KDF) derive(pass string, salt []byte) ([]byte, error) {
	if k.Name != "argon2id" || k.Time < 1 || k.Memory < 19*1024 || k.Memory > 4<<20 || k.Threads < 1 {
		return nil, errors.New("vault: unsupported or too weak key derivation")
	}
	return argon2.IDKey([]byte(pass), salt, k.Time, k.Memory, k.Threads, 32), nil
}

// Secret is a credential's confidential material. It is never written in
// clear and never leaves the collecting component.
type Secret struct {
	Username   string `json:"username,omitempty"`
	Password   string `json:"password,omitempty"`
	PrivateKey string `json:"private_key,omitempty"` // SSH, PEM
	Token      string `json:"token,omitempty"`
	// SNMPv3.
	AuthProto string `json:"auth_proto,omitempty"` // SHA-256
	AuthKey   string `json:"auth_key,omitempty"`
	PrivProto string `json:"priv_proto,omitempty"` // AES
	PrivKey   string `json:"priv_key,omitempty"`
	// WinRM and hypervisors: the server's CA (PEM) and, for hypervisors,
	// the platform ("proxmox", "vsphere"). Not secret, kept with the rest.
	CACert   string `json:"ca_cert,omitempty"`
	Platform string `json:"platform,omitempty"`
}

// Entry is one stored credential with its scope. The secret is held only in
// memory after Decrypt; on disk it is the ciphertext.
type Entry struct {
	ID      string    `json:"id"`
	Kind    string    `json:"kind"`
	Label   string    `json:"label"`
	Scope   []string  `json:"scope"` // CIDRs or host identifiers it may be used against
	Created time.Time `json:"created"`
	// Rotated is when the secret was last replaced (B30); zero: never
	// since Created.
	Rotated time.Time `json:"rotated,omitempty"`
	// Secret is set only after Decrypt; empty on a listing.
	Secret *Secret `json:"secret,omitempty"`
}

// InScope reports whether target (a host identifier already matched by the
// caller to this entry's declared scope) is covered. Scope matching by CIDR
// is done by the collector against this list; here we only guard emptiness.
func (e Entry) InScope(scope []string) bool {
	for _, s := range e.Scope {
		for _, want := range scope {
			if s == want {
				return true
			}
		}
	}
	return false
}

// file is the on-disk shape.
type file struct {
	Format  string        `json:"format"`
	KDF     *KDF          `json:"kdf,omitempty"` // v2 only
	Salt    []byte        `json:"salt"`
	Check   []byte        `json:"check"` // encrypts a fixed marker, to verify the passphrase
	Entries []storedEntry `json:"entries"`
}

type storedEntry struct {
	ID      string    `json:"id"`
	Kind    string    `json:"kind"`
	Label   string    `json:"label"`
	Scope   []string  `json:"scope"`
	Created time.Time `json:"created"`
	Rotated time.Time `json:"rotated,omitempty"`
	Nonce   []byte    `json:"nonce"`
	Cipher  []byte    `json:"cipher"`
}

const (
	vaultFormatV1 = "ghost.vault.v1" // PBKDF2, read and migrated only
	vaultFormat   = "ghost.vault.v2" // Argon2id
)

var checkMarker = []byte("ghost-vault-ok")

// Vault is an open credential store.
type Vault struct {
	path string
	key  []byte
	f    file
}

// Open opens (or creates) the vault at path with the given passphrase. A
// wrong passphrase on an existing vault is refused (ErrPassphrase).
var ErrPassphrase = errors.New("vault: wrong passphrase")

func Open(path, passphrase string) (*Vault, error) {
	if passphrase == "" {
		return nil, errors.New("vault: a passphrase is required")
	}
	raw, err := os.ReadFile(path) // #nosec G304 -- the operator's own vault
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		return create(path, passphrase)
	}
	var f file
	if err := json.Unmarshal(raw, &f); err != nil || (f.Format != vaultFormat && f.Format != vaultFormatV1) {
		return nil, errors.New("vault: not a GHOST vault")
	}
	var key []byte
	if f.Format == vaultFormatV1 {
		key, err = pbkdf2.Key(sha256.New, passphrase, f.Salt, pbkdf2Iter, 32)
	} else if f.KDF == nil {
		err = errors.New("vault: missing key derivation parameters")
	} else {
		key, err = f.KDF.derive(passphrase, f.Salt)
	}
	if err != nil {
		return nil, err
	}
	if got, err := decrypt(key, f.Check); err != nil || subtle.ConstantTimeCompare(got, checkMarker) != 1 {
		return nil, ErrPassphrase
	}
	v := &Vault{path: path, key: key, f: f}
	if f.Format == vaultFormatV1 {
		if err := v.migrate(passphrase); err != nil {
			return nil, fmt.Errorf("vault: migration to Argon2id: %w", err)
		}
	}
	return v, nil
}

// migrate re-encrypts every entry under a fresh Argon2id key (new salt) and
// rewrites the file as v2. The v1 file is replaced atomically, only once
// every entry has been re-encrypted.
func (v *Vault) migrate(passphrase string) error {
	salt := make([]byte, 16)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return err
	}
	kdf := DefaultKDF
	key, err := kdf.derive(passphrase, salt)
	if err != nil {
		return err
	}
	check, err := encrypt(key, checkMarker)
	if err != nil {
		return err
	}
	nf := file{Format: vaultFormat, KDF: &kdf, Salt: salt, Check: check}
	for _, e := range v.f.Entries {
		plain, err := decrypt(v.key, e.Cipher)
		if err != nil {
			return err
		}
		ct, err := encrypt(key, plain)
		if err != nil {
			return err
		}
		e.Cipher = ct
		nf.Entries = append(nf.Entries, e)
	}
	v.key, v.f = key, nf
	return v.save()
}

func create(path, passphrase string) (*Vault, error) {
	salt := make([]byte, 16)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return nil, err
	}
	kdf := DefaultKDF
	key, err := kdf.derive(passphrase, salt)
	if err != nil {
		return nil, err
	}
	check, err := encrypt(key, checkMarker)
	if err != nil {
		return nil, err
	}
	v := &Vault{path: path, key: key, f: file{Format: vaultFormat, KDF: &kdf, Salt: salt, Check: check}}
	return v, v.save()
}

// List returns the entries without their secrets, sorted by label.
func (v *Vault) List() []Entry {
	out := make([]Entry, 0, len(v.f.Entries))
	for _, e := range v.f.Entries {
		out = append(out, Entry{ID: e.ID, Kind: e.Kind, Label: e.Label, Scope: e.Scope, Created: e.Created, Rotated: e.Rotated})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Label < out[j].Label })
	return out
}

// Put stores (or replaces) a credential.
func (v *Vault) Put(e Entry, s Secret) error {
	if e.ID == "" || e.Kind == "" || len(e.Scope) == 0 {
		return errors.New("vault: id, kind and a non-empty scope are required")
	}
	raw, err := json.Marshal(s) // #nosec G117 -- the secret is marshalled only to be encrypted by the vault before it is written
	if err != nil {
		return err
	}
	ct, err := encrypt(v.key, raw)
	if err != nil {
		return err
	}
	se := storedEntry{ID: e.ID, Kind: e.Kind, Label: e.Label, Scope: e.Scope, Created: time.Now().UTC(), Cipher: ct}
	for i := range v.f.Entries {
		if v.f.Entries[i].ID == e.ID {
			se.Created, se.Rotated = v.f.Entries[i].Created, se.Created
			v.f.Entries[i] = se
			return v.save()
		}
	}
	v.f.Entries = append(v.f.Entries, se)
	return v.save()
}

// Get decrypts one credential's secret (used by the collector only).
func (v *Vault) Get(id string) (Entry, error) {
	for _, e := range v.f.Entries {
		if e.ID == id {
			raw, err := decrypt(v.key, e.Cipher)
			if err != nil {
				return Entry{}, err
			}
			var s Secret
			if err := json.Unmarshal(raw, &s); err != nil {
				return Entry{}, err
			}
			return Entry{ID: e.ID, Kind: e.Kind, Label: e.Label, Scope: e.Scope, Created: e.Created, Secret: &s}, nil
		}
	}
	return Entry{}, fmt.Errorf("vault: no credential %q", id)
}

// Delete removes a credential.
func (v *Vault) Delete(id string) error {
	for i := range v.f.Entries {
		if v.f.Entries[i].ID == id {
			v.f.Entries = append(v.f.Entries[:i], v.f.Entries[i+1:]...)
			return v.save()
		}
	}
	return fmt.Errorf("vault: no credential %q", id)
}

func (v *Vault) save() error {
	if err := os.MkdirAll(filepath.Dir(v.path), 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(v.f, "", "  ")
	if err != nil {
		return err
	}
	tmp := v.path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, v.path)
}

// encrypt and decrypt use AES-256-GCM with a random nonce prepended.
func encrypt(key, plain []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	return gcm.Seal(nonce, nonce, plain, nil), nil
}

func decrypt(key, ct []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(ct) < gcm.NonceSize() {
		return nil, errors.New("vault: ciphertext too short")
	}
	nonce, body := ct[:gcm.NonceSize()], ct[gcm.NonceSize():]
	return gcm.Open(nil, nonce, body, nil)
}

// Age is how long the entry's secret has been in use.
func (e Entry) Age(now time.Time) time.Duration {
	since := e.Created
	if e.Rotated.After(since) {
		since = e.Rotated
	}
	return now.Sub(since)
}

// Due lists the credentials whose secret is older than maxAge (B30:
// rotation), the oldest first.
func (v *Vault) Due(maxAge time.Duration, now time.Time) []Entry {
	var out []Entry
	for _, e := range v.List() {
		if e.Age(now) > maxAge {
			out = append(out, e)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Age(now) > out[j].Age(now) })
	return out
}
