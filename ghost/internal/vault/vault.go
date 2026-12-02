// Package vault stores the read-only credentials an administrator confides to
// GHOST so it can collect configuration without an agent (E2): SSH, WinRM,
// SNMPv3, hypervisor and directory accounts. Each credential is encrypted at
// rest (AES-256-GCM) under a key derived from the operator's secret
// (PBKDF2-HMAC-SHA256, standard library), and carries a scope: the networks
// or hosts it may be used against, never elsewhere. Only the component that
// collects decrypts a credential; the console web layer never does.
//
// No homemade cryptography: AES-GCM and PBKDF2 come from the standard
// library (CLAUDE.md).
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

// pbkdf2Iter is the iteration count: high, so a stolen file resists guessing.
const pbkdf2Iter = 600_000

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
}

// Entry is one stored credential with its scope. The secret is held only in
// memory after Decrypt; on disk it is the ciphertext.
type Entry struct {
	ID      string    `json:"id"`
	Kind    string    `json:"kind"`
	Label   string    `json:"label"`
	Scope   []string  `json:"scope"` // CIDRs or host identifiers it may be used against
	Created time.Time `json:"created"`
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
	Nonce   []byte    `json:"nonce"`
	Cipher  []byte    `json:"cipher"`
}

const vaultFormat = "ghost.vault.v1"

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
	if err := json.Unmarshal(raw, &f); err != nil || f.Format != vaultFormat {
		return nil, errors.New("vault: not a GHOST vault")
	}
	key, err := pbkdf2.Key(sha256.New, passphrase, f.Salt, pbkdf2Iter, 32)
	if err != nil {
		return nil, err
	}
	if got, err := decrypt(key, f.Check); err != nil || subtle.ConstantTimeCompare(got, checkMarker) != 1 {
		return nil, ErrPassphrase
	}
	return &Vault{path: path, key: key, f: f}, nil
}

func create(path, passphrase string) (*Vault, error) {
	salt := make([]byte, 16)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return nil, err
	}
	key, err := pbkdf2.Key(sha256.New, passphrase, salt, pbkdf2Iter, 32)
	if err != nil {
		return nil, err
	}
	check, err := encrypt(key, checkMarker)
	if err != nil {
		return nil, err
	}
	v := &Vault{path: path, key: key, f: file{Format: vaultFormat, Salt: salt, Check: check}}
	return v, v.save()
}

// List returns the entries without their secrets, sorted by label.
func (v *Vault) List() []Entry {
	out := make([]Entry, 0, len(v.f.Entries))
	for _, e := range v.f.Entries {
		out = append(out, Entry{ID: e.ID, Kind: e.Kind, Label: e.Label, Scope: e.Scope, Created: e.Created})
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
			se.Created = v.f.Entries[i].Created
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
