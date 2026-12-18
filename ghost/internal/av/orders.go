// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package av

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/SamGhosted/SENTINEL/ghost/internal/pqsig"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/approval"
	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
)

// Response orders (A2). An order asks one agent to quarantine or restore
// one file. The agent does not trust a list of names: it verifies itself
// each approver's Ed25519 signature, with the message GHOST already uses
// for approvals (approval.ApprovalSigningMessage), over a digest that binds
// everything the approver agreed to: order, nonce, agent, action, file and
// its digest, alert, mandate, requester, the approver's role and the
// approval's expiry. The approvers' public keys come from a list signed by
// the console's key (trusted_keys), installed with a strictly increasing
// version. An executed order is remembered (persistently) and never runs
// twice.

// OrderFormat names a response order.
const OrderFormat = "ghost.av.order.v2"

// Approver roles.
const (
	RoleProvider = "provider"
	RoleClient   = "client"
)

// Approval is one approver's signed agreement.
type Approval struct {
	Approver  string `json:"approver"`
	Role      string `json:"role"`
	KeyID     string `json:"key_id"`
	At        string `json:"at"`
	Expires   string `json:"expires"`
	Signature string `json:"signature"` // base64 Ed25519 over ApprovalSigningMessage
}

// Order asks an agent to quarantine (or restore) one file.
type Order struct {
	Format     string     `json:"format"`
	ID         string     `json:"id"`
	Nonce      string     `json:"nonce"`
	Agent      string     `json:"agent"`
	Action     string     `json:"action"` // quarantine, restore
	Path       string     `json:"path"`
	SHA256     string     `json:"sha256"`
	Quarantine string     `json:"quarantine,omitempty"` // ID, for restore
	Alert      string     `json:"alert"`
	Mandate    string     `json:"mandate"`
	Requester  string     `json:"requester"`
	Expires    string     `json:"expires"`
	Approvals  []Approval `json:"approvals"`
	KeyID      string     `json:"key_id"`
	Signature  string     `json:"signature"`
}

func (o Order) msg() []byte { c := o; c.Signature = ""; return message("ghost/av/order/v2\x00", c) }

// NewOrderDraft prepares an order to be approved: a unique identifier and
// nonce, and an expiry.
func NewOrderDraft(o Order, ttl time.Duration, now time.Time) Order {
	var b [16]byte
	_, _ = rand.Read(b[:])
	o.Format, o.Nonce = OrderFormat, hex.EncodeToString(b[:])
	if o.ID == "" {
		o.ID = "O-" + hex.EncodeToString(b[:6])
	}
	o.Expires = now.Add(ttl).UTC().Format(time.RFC3339)
	o.Approvals, o.KeyID, o.Signature = nil, "", ""
	return o
}

// ApprovalDigest is what an approver signs (through
// approval.ApprovalSigningMessage): every field of the order an approver
// agrees to, with the approver's role and the approval's expiry,
// length-prefixed under a domain separator.
func ApprovalDigest(o Order, role, expires string) [32]byte {
	var b bytes.Buffer
	for _, f := range []string{"ghost/av/order-approval/v2", o.ID, o.Nonce, o.Agent, o.Action, o.Path, strings.ToLower(o.SHA256),
		o.Quarantine, o.Alert, o.Mandate, o.Requester, o.Expires, role, expires} {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(f)))
		b.Write(n[:])
		b.WriteString(f)
	}
	return sha256.Sum256(b.Bytes())
}

// Approve adds the signed approval of approver (role, key) to a draft. The
// approval expires at expires, never after the order.
func Approve(o Order, approver, role, keyID string, key ed25519.PrivateKey, expires, now time.Time) (Order, error) {
	oe, err := time.Parse(time.RFC3339, o.Expires)
	if err != nil {
		return Order{}, errors.New("av: the draft has no valid expiry")
	}
	if expires.After(oe) {
		expires = oe
	}
	exp := expires.UTC().Format(time.RFC3339)
	d := ApprovalDigest(o, role, exp)
	sig := ed25519.Sign(key, approval.ApprovalSigningMessage(approver, keyID, d))
	o.Approvals = append(o.Approvals, Approval{Approver: approver, Role: role, KeyID: keyID, At: now.UTC().Format(time.RFC3339),
		Expires: exp, Signature: base64.StdEncoding.EncodeToString(sig)})
	o.KeyID, o.Signature = "", "" // any console signature no longer covers the order
	return o, nil
}

// SignOrder signs an approved order (the console's key).
func SignOrder(o Order, priv ed25519.PrivateKey) Order {
	o.Format = OrderFormat
	o.KeyID = audit.KeyIDOf(priv.Public().(ed25519.PublicKey))
	o.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, o.msg()))
	return o
}

// ApproversFormat names the signed list of approval keys.
const ApproversFormat = "ghost.av.approvers.v1"

// ApproverKey is one approval key.
type ApproverKey struct {
	KeyID     string `json:"key_id"`
	PublicKey string `json:"public_key"` // base64, 32 bytes
	Subject   string `json:"subject"`
	Role      string `json:"role"` // provider or client
	Revoked   bool   `json:"revoked,omitempty"`
}

// Approvers is the signed list of approval keys and the rule an order must
// meet: MinApprovals distinct approvers (other than the requester), of
// which MinClient with the client role.
type Approvers struct {
	Format       string        `json:"format"`
	Version      int64         `json:"version"`
	Issued       string        `json:"issued"`
	MinApprovals int           `json:"min_approvals"`
	MinClient    int           `json:"min_client"`
	Keys         []ApproverKey `json:"keys"`
	KeyID        string        `json:"key_id"`
	Signature    string        `json:"signature"`
}

func (a Approvers) msg() []byte {
	c := a
	c.Signature = ""
	return message("ghost/av/approvers/v1\x00", c)
}

// SignApprovers checks and signs an approver list (console side).
func SignApprovers(a Approvers, priv ed25519.PrivateKey) (Approvers, error) {
	a.Format = ApproversFormat
	if err := a.check(); err != nil {
		return Approvers{}, err
	}
	a.KeyID = audit.KeyIDOf(priv.Public().(ed25519.PublicKey))
	a.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, a.msg()))
	return a, nil
}

func (a Approvers) check() error {
	if a.MinApprovals < 2 {
		return errors.New("av: an order needs at least two approvers (min_approvals ≥ 2)")
	}
	if a.MinClient < 0 || a.MinClient > a.MinApprovals {
		return errors.New("av: min_client out of range")
	}
	seen := map[string]bool{}
	for _, k := range a.Keys {
		pub, err := base64.StdEncoding.DecodeString(k.PublicKey)
		if err != nil || !pqsig.ValidPublicKey(pub) {
			return fmt.Errorf("av: approver key %q: base64 Ed25519 public key expected", k.KeyID)
		}
		if k.KeyID == "" || k.Subject == "" || seen[k.KeyID] {
			return fmt.Errorf("av: approver key %q: missing or repeated identifier, or no subject", k.KeyID)
		}
		if k.Role != RoleProvider && k.Role != RoleClient {
			return fmt.Errorf("av: approver key %q: role must be provider or client", k.KeyID)
		}
		seen[k.KeyID] = true
	}
	return nil
}

// OpenApprovers verifies a signed approver list; its version must be
// strictly newer than current (an older list could bring a revoked key
// back).
func OpenApprovers(raw []byte, keys []ed25519.PublicKey, current int64) (Approvers, error) {
	var a Approvers
	if err := json.Unmarshal(raw, &a); err != nil || a.Format != ApproversFormat {
		return Approvers{}, errors.New("av: not an approver list")
	}
	if err := verify(keys, a.KeyID, a.Signature, a.msg()); err != nil {
		return Approvers{}, err
	}
	if a.Version <= current {
		return Approvers{}, fmt.Errorf("av: approver list version %d not newer than %d (replay refused)", a.Version, current)
	}
	if err := a.check(); err != nil {
		return Approvers{}, err
	}
	return a, nil
}

// OpenOrder verifies an order for this agent: the console's signature,
// then every approval against the approver list. It does not record the
// order: Replay does, before execution.
func OpenOrder(raw []byte, keys []ed25519.PublicKey, list *Approvers, agent string, now time.Time) (Order, error) {
	var o Order
	if err := json.Unmarshal(raw, &o); err != nil || o.Format != OrderFormat {
		return Order{}, errors.New("av: not an order")
	}
	if err := verify(keys, o.KeyID, o.Signature, o.msg()); err != nil {
		return Order{}, err
	}
	if o.Agent != agent {
		return Order{}, errors.New("av: order for another agent")
	}
	if o.Action != "quarantine" && o.Action != "restore" {
		return Order{}, errors.New("av: unknown action")
	}
	exp, err := time.Parse(time.RFC3339, o.Expires)
	if err != nil || !now.Before(exp) {
		return Order{}, errors.New("av: order expired")
	}
	if o.ID == "" || len(o.Nonce) < 16 || o.Mandate == "" || o.Requester == "" {
		return Order{}, errors.New("av: the order needs an identifier, a nonce, a mandate and a requester")
	}
	if o.Action == "quarantine" && len(o.SHA256) != 64 {
		return Order{}, errors.New("av: the order names the file's digest")
	}
	if list == nil {
		return Order{}, errors.New("av: no approver list installed: orders are refused")
	}
	byKey := map[string]ApproverKey{}
	for _, k := range list.Keys {
		byKey[k.KeyID] = k
	}
	approvers, clients := map[string]bool{}, 0
	for _, a := range o.Approvals {
		k, ok := byKey[a.KeyID]
		switch {
		case !ok:
			return Order{}, fmt.Errorf("av: approval by %q: unknown key %q", a.Approver, a.KeyID)
		case k.Revoked:
			return Order{}, fmt.Errorf("av: approval by %q: key %q is revoked", a.Approver, a.KeyID)
		case !strings.EqualFold(k.Subject, a.Approver):
			return Order{}, fmt.Errorf("av: approval by %q: key %q belongs to %q", a.Approver, a.KeyID, k.Subject)
		case k.Role != a.Role:
			return Order{}, fmt.Errorf("av: approval by %q: role %q, the key grants %q", a.Approver, a.Role, k.Role)
		case strings.EqualFold(a.Approver, o.Requester):
			return Order{}, fmt.Errorf("av: %q requested the order and cannot approve it", a.Approver)
		case approvers[strings.ToLower(a.Approver)]:
			return Order{}, fmt.Errorf("av: %q approved twice", a.Approver)
		}
		ae, err := time.Parse(time.RFC3339, a.Expires)
		if err != nil || !now.Before(ae) || ae.After(exp) {
			return Order{}, fmt.Errorf("av: approval by %q expired or beyond the order", a.Approver)
		}
		pub, _ := base64.StdEncoding.DecodeString(k.PublicKey)
		sig, err := base64.StdEncoding.DecodeString(a.Signature)
		if err != nil || !pqsig.VerifyAny(pub, "ghost.av.v1", approval.ApprovalSigningMessage(a.Approver, a.KeyID, ApprovalDigest(o, a.Role, a.Expires)), sig) {
			return Order{}, fmt.Errorf("av: approval by %q: invalid signature (the order was changed after approval, or the key does not match)", a.Approver)
		}
		approvers[strings.ToLower(a.Approver)] = true
		if a.Role == RoleClient {
			clients++
		}
	}
	if len(approvers) < list.MinApprovals || clients < list.MinClient {
		return Order{}, fmt.Errorf("av: %d valid approval(s) (%d client), the list requires %d (%d client)", len(approvers), clients, list.MinApprovals, list.MinClient)
	}
	return o, nil
}

// Replay remembers the orders already executed (identifier and nonce),
// durably, until they expire: an order runs at most once, even after a
// restart.
type Replay struct {
	path string
	mu   sync.Mutex
	seen map[string]time.Time // "id/nonce" -> order expiry
}

type replayRecord struct {
	Key     string    `json:"key"`
	Expires time.Time `json:"expires"`
}

// OpenReplay loads the executed orders kept in dir.
func OpenReplay(dir string) (*Replay, error) {
	r := &Replay{path: filepath.Join(dir, "orders-executed.jsonl"), seen: map[string]time.Time{}}
	raw, err := os.ReadFile(r.path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	for i, ln := range bytes.Split(raw, []byte("\n")) {
		if len(ln) == 0 {
			continue
		}
		var rec replayRecord
		if json.Unmarshal(ln, &rec) != nil || rec.Key == "" {
			// A torn last line is a write never reported done; anything
			// else is damage, and forgetting executed orders is not safe.
			if i == len(bytes.Split(raw, []byte("\n")))-1 {
				break
			}
			return nil, fmt.Errorf("av: executed orders file damaged at line %d: refusing to forget them", i+1)
		}
		r.seen[rec.Key] = rec.Expires
	}
	return r, nil
}

func replayKey(o Order) string { return o.ID + "/" + o.Nonce }

// Claim records o as executed (synced to disk) before it runs. An order
// with the same identifier, or the same nonce, is refused.
func (r *Replay) Claim(o Order, exp time.Time, now time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for k, e := range r.seen {
		if now.After(e.Add(24 * time.Hour)) {
			delete(r.seen, k) // long expired: it could not pass OpenOrder any more
			continue
		}
		id, nonce, _ := strings.Cut(k, "/")
		if id == o.ID || nonce == o.Nonce {
			return fmt.Errorf("av: order %s already executed (replay refused)", o.ID)
		}
	}
	b, _ := json.Marshal(replayRecord{Key: replayKey(o), Expires: exp})
	f, err := os.OpenFile(r.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := f.Write(append(b, '\n')); err != nil {
		return fmt.Errorf("av: order not recorded, not executed: %w", err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("av: order not recorded, not executed: %w", err)
	}
	r.seen[replayKey(o)] = exp
	return nil
}

// SignOrderHybrid is SignOrder with the console's hybrid key.
func SignOrderHybrid(o Order, k *pqsig.PrivateKey) (Order, error) {
	o.Format = OrderFormat
	o.KeyID, o.Signature = audit.KeyIDOf(k.Public().Bytes()), ""
	sig, err := k.Sign("ghost.av.v1", o.msg())
	if err != nil {
		return Order{}, err
	}
	o.Signature = base64.StdEncoding.EncodeToString(sig)
	return o, nil
}

// SignApproversHybrid is SignApprovers with the console's hybrid key.
func SignApproversHybrid(a Approvers, k *pqsig.PrivateKey) (Approvers, error) {
	a.Format = ApproversFormat
	if err := a.check(); err != nil {
		return Approvers{}, err
	}
	a.KeyID, a.Signature = audit.KeyIDOf(k.Public().Bytes()), ""
	sig, err := k.Sign("ghost.av.v1", a.msg())
	if err != nil {
		return Approvers{}, err
	}
	a.Signature = base64.StdEncoding.EncodeToString(sig)
	return a, nil
}

// ApproveHybrid is Approve with an approver's hybrid key.
func ApproveHybrid(o Order, approver, role, keyID string, k *pqsig.PrivateKey, expires, now time.Time) (Order, error) {
	oe, err := time.Parse(time.RFC3339, o.Expires)
	if err != nil {
		return Order{}, errors.New("av: the draft has no valid expiry")
	}
	if expires.After(oe) {
		expires = oe
	}
	exp := expires.UTC().Format(time.RFC3339)
	sig, err := k.Sign("ghost.av.v1", approval.ApprovalSigningMessage(approver, keyID, ApprovalDigest(o, role, exp)))
	if err != nil {
		return Order{}, err
	}
	o.Approvals = append(o.Approvals, Approval{Approver: approver, Role: role, KeyID: keyID, At: now.UTC().Format(time.RFC3339),
		Expires: exp, Signature: base64.StdEncoding.EncodeToString(sig)})
	o.KeyID, o.Signature = "", ""
	return o, nil
}
