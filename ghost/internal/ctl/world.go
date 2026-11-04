package ctl

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/mandate"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
)

const (
	// WorldFile, SignersFile, MandatesDir, KillFile and SocketFile are the
	// names of the state inside the data directory.
	WorldFile   = "world.json"
	SignersFile = "signers.json"
	MandatesDir = "mandates"
	KillFile    = "kill.jsonl"
	SocketFile  = "ghostd.sock"
	SignerDir   = "signers"

	maxStateFile = 1 << 20
)

var idRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// ValidID reports whether s may be used as an identifier that becomes part of
// a file name (mandate, key).
func ValidID(s string) bool { return idRE.MatchString(s) }

// World is the development decision data other than mandates: the assets,
// their ownership, who may operate and approve. It is read from world.json
// when the server starts (the v0 stores are in memory).
//
// Ownership proofs declared here are a development shortcut: they are stamped
// as verified when the server starts and expire after ProofTTLHours. The
// ownership package that produces real proofs is not wired in yet.
type World struct {
	Assets         []WorldAsset        `json:"assets"`
	Proofs         []WorldProof        `json:"proofs"`
	Operators      []WorldMember       `json:"operators"`
	Approvers      []WorldApprover     `json:"approvers"`
	Notifications  []WorldNotification `json:"notifications"`   // SOC / client officer warned before an L3 campaign
	Resolve        map[string][]string `json:"resolve"`         // fixed addresses, bypassing DNS
	InstanceAdmins []string            `json:"instance_admins"` // may engage the instance-wide stop
	ProofTTLHours  int                 `json:"proof_ttl_hours"` // default 24
}

type WorldAsset struct {
	ID         string          `json:"id"`
	Org        string          `json:"org"`
	Kind       model.AssetKind `json:"kind"`
	Identifier string          `json:"identifier"`
	Fragile    bool            `json:"fragile,omitempty"`
}

type WorldProof struct {
	Asset  string            `json:"asset"`
	Method model.ProofMethod `json:"method,omitempty"` // default dns_txt
}

type WorldMember struct {
	Mandate string `json:"mandate"`
	Subject string `json:"subject"`
}

// WorldNotification declares that the SOC (kind "soc", default) or a client
// officer (kind "client_officer", blind tests) was warned of a campaign
// (§12.1). A request names its campaign in Params["campaign"].
type WorldNotification struct {
	Mandate  string `json:"mandate"`
	Campaign string `json:"campaign"`
	Kind     string `json:"kind,omitempty"`
}

type WorldApprover struct {
	Mandate string `json:"mandate"`
	Subject string `json:"subject"`
	Role    string `json:"role"` // "provider" or "client"
}

// readBounded reads a state file of at most maxStateFile bytes.
func readBounded(path string) ([]byte, error) {
	f, err := os.Open(path) // #nosec G304 -- operator's data directory
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, maxStateFile+1))
	if err == nil && len(b) > maxStateFile {
		err = fmt.Errorf("%s: larger than %d bytes", filepath.Base(path), maxStateFile)
	}
	return b, err
}

func strictDecode(b []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("unexpected data after the JSON value")
	}
	return nil
}

// LoadWorld reads path. A missing file is an empty world: nothing is in
// scope, so every request is refused.
func LoadWorld(path string) (World, error) {
	b, err := readBounded(path)
	if errors.Is(err, os.ErrNotExist) {
		return World{}, nil
	}
	if err != nil {
		return World{}, err
	}
	var w World
	if err := strictDecode(b, &w); err != nil {
		return World{}, fmt.Errorf("%s: %w", filepath.Base(path), err)
	}
	return w, nil
}

// Apply fills the decision stores. now stamps the declared proofs.
func (w World) Apply(s *policy.MemStore, now time.Time) error {
	ttl := time.Duration(w.ProofTTLHours) * time.Hour
	if w.ProofTTLHours == 0 {
		ttl = 24 * time.Hour
	} else if w.ProofTTLHours < 0 {
		return errors.New("world: proof_ttl_hours must be positive")
	}
	known := map[string]bool{}
	for _, a := range w.Assets {
		if a.ID == "" || a.Org == "" || a.Identifier == "" || a.Kind == "" {
			return errors.New("world: an asset needs id, org, kind and identifier")
		}
		if known[a.ID] {
			return fmt.Errorf("world: duplicate asset %q", a.ID)
		}
		known[a.ID] = true
		s.PutAsset(model.Asset{ID: a.ID, OrgID: a.Org, Kind: a.Kind, Identifier: a.Identifier, Fragile: a.Fragile})
	}
	for _, p := range w.Proofs {
		if !known[p.Asset] {
			return fmt.Errorf("world: proof for unknown asset %q", p.Asset)
		}
		method := p.Method
		switch method {
		case "":
			method = model.ProofDNSTXT
		case model.ProofDNSTXT, model.ProofWellKnown, model.ProofAttested:
		default:
			return fmt.Errorf("world: unknown proof method %q", method)
		}
		s.PutProof(model.OwnershipProof{AssetID: p.Asset, Method: method, VerifiedAt: now, ExpiresAt: now.Add(ttl), Valid: true})
	}
	for _, o := range w.Operators {
		if o.Mandate == "" || o.Subject == "" {
			return errors.New("world: an operator needs mandate and subject")
		}
		s.AddOperator(o.Mandate, o.Subject)
	}
	for _, a := range w.Approvers {
		if a.Mandate == "" || a.Subject == "" {
			return errors.New("world: an approver needs mandate and subject")
		}
		switch a.Role {
		case "provider":
			s.AddApprover(a.Mandate, a.Subject, policy.ProviderApprover)
		case "client":
			s.AddApprover(a.Mandate, a.Subject, policy.ClientApprover)
		default:
			return fmt.Errorf("world: approver role must be provider or client, not %q", a.Role)
		}
	}
	for _, n := range w.Notifications {
		if n.Mandate == "" || n.Campaign == "" {
			return errors.New("world: a notification needs mandate and campaign")
		}
		switch n.Kind {
		case "", "soc":
			s.RecordNotification(n.Mandate, n.Campaign, policy.NotifySOC)
		case "client_officer":
			s.RecordNotification(n.Mandate, n.Campaign, policy.NotifyClientOfficer)
		default:
			return fmt.Errorf("world: unknown notification kind %q", n.Kind)
		}
	}
	return nil
}

// resolver answers from the fixed addresses of the world, then literal IP
// addresses, then DNS. Ranges and anything unresolved are refused (the
// decision point then denies, fail closed).
type resolver struct {
	static policy.StaticResolver
	net    *net.Resolver
}

func newResolver(fixed map[string][]string) resolver {
	st := policy.StaticResolver{}
	for name, addrs := range fixed {
		n, err := policy.NormalizeTarget(name)
		if err != nil {
			continue
		}
		st[n] = addrs
	}
	return resolver{static: st, net: net.DefaultResolver}
}

func (r resolver) Resolve(ctx context.Context, identifier string) ([]string, error) {
	if a, err := r.static.Resolve(ctx, identifier); err == nil {
		return a, nil
	}
	n, err := policy.NormalizeTarget(identifier)
	if err != nil || strings.Contains(n, "/") {
		return nil, policy.ErrNotFound
	}
	if ip, err := netip.ParseAddr(n); err == nil {
		return []string{ip.String()}, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	ips, err := r.net.LookupNetIP(ctx, "ip", n)
	if err != nil || len(ips) == 0 {
		return nil, policy.ErrNotFound
	}
	out := make([]string, 0, len(ips))
	for _, ip := range ips {
		out = append(out, ip.Unmap().String())
	}
	return out, nil
}

// signerRecord is the file form of a registered signatory public key.
type signerRecord struct {
	Org       string `json:"org"`
	Signer    string `json:"signer"`
	KeyID     string `json:"key_id"`
	PublicKey string `json:"public_key"` // base64 of the 32-byte Ed25519 key
	Revoked   bool   `json:"revoked,omitempty"`
}

// SignerStore is the mandate.KeyStore of the server: public keys only,
// persisted in signers.json.
type SignerStore struct {
	path string
	mu   sync.Mutex
	recs []signerRecord
}

// OpenSigners loads (or starts) the signatory directory at path.
func OpenSigners(path string) (*SignerStore, error) {
	s := &SignerStore{path: path}
	b, err := readBounded(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	if err := strictDecode(b, &s.recs); err != nil {
		return nil, fmt.Errorf("%s: %w", filepath.Base(path), err)
	}
	return s, nil
}

func (s *SignerStore) SignerKey(_ context.Context, orgID, keyID string) (mandate.SignerKey, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.recs {
		if r.Org != orgID || r.KeyID != keyID {
			continue
		}
		raw, err := base64.StdEncoding.DecodeString(r.PublicKey)
		if err != nil || len(raw) != ed25519.PublicKeySize {
			return mandate.SignerKey{}, errors.New("ctl: malformed signatory key")
		}
		return mandate.SignerKey{OrgID: r.Org, Signer: r.Signer, KeyID: r.KeyID, PublicKey: raw, Revoked: r.Revoked}, nil
	}
	return mandate.SignerKey{}, mandate.ErrKeyNotFound
}

// Add registers a key. Re-registering the same key is a no-op; a different
// key under an existing (org, key ID) is refused: a key is never replaced.
func (s *SignerStore) Add(org, signer, keyID string, pub ed25519.PublicKey) error {
	if org == "" || signer == "" || !ValidID(keyID) || len(pub) != ed25519.PublicKeySize {
		return errors.New("ctl: invalid signatory key")
	}
	enc := base64.StdEncoding.EncodeToString(pub)
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.recs {
		if r.Org == org && r.KeyID == keyID {
			if r.PublicKey == enc && r.Signer == signer {
				return nil
			}
			return fmt.Errorf("ctl: key %q is already registered for organisation %q with other content", keyID, org)
		}
	}
	next := append(append([]signerRecord(nil), s.recs...), signerRecord{Org: org, Signer: signer, KeyID: keyID, PublicKey: enc})
	b, err := json.MarshalIndent(next, "", "  ")
	if err != nil {
		return err
	}
	if err := writeFileAtomic(s.path, append(b, '\n'), 0o600); err != nil {
		return err
	}
	s.recs = next
	return nil
}

// writeFileAtomic writes via a temporary file in the same directory, then
// renames: a reader never sees a partial file and a planted symlink is
// replaced, not followed.
func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() { _ = os.Remove(tmp) }()
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Chmod(perm); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
