package av

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
)

// Signed signature packs and response orders (Ed25519, Go standard
// library), on the model of the intelligence packs.

// PackFormat names a signature pack.
const PackFormat = "ghost.av.signatures.v1"

// Pack is a signature update.
type Pack struct {
	Format    string            `json:"format"`
	Version   int64             `json:"version"` // strictly increasing: an older pack is refused
	Issued    string            `json:"issued"`
	Rules     []string          `json:"rules"`  // YARA sources
	Hashes    map[string]string `json:"hashes"` // sha256 -> name (sources whose licence allows it)
	Sources   []string          `json:"sources"`
	KeyID     string            `json:"key_id"`
	Signature string            `json:"signature"`
}

func message(domain string, v any) []byte {
	b, _ := json.Marshal(v)
	return append([]byte(domain), b...)
}

func (p Pack) msg() []byte { c := p; c.Signature = ""; return message("ghost/av/pack/v1\x00", c) }

// SignPack signs a pack, after checking that its rules compile.
func SignPack(p Pack, priv ed25519.PrivateKey) (Pack, error) {
	p.Format = PackFormat
	if _, err := NewScanner(p.Rules, p.Hashes); err != nil {
		return Pack{}, err
	}
	p.KeyID = audit.KeyIDOf(priv.Public().(ed25519.PublicKey))
	p.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, p.msg()))
	return p, nil
}

func verify(keys []ed25519.PublicKey, keyID, sig string, msg []byte) error {
	raw, err := base64.StdEncoding.DecodeString(sig)
	if err != nil {
		return errors.New("av: bad signature encoding")
	}
	for _, k := range keys {
		if audit.KeyIDOf(k) == keyID && ed25519.Verify(k, msg, raw) {
			return nil
		}
	}
	return errors.New("av: signature not valid for a trusted key")
}

// OpenPack verifies a pack and refuses a version not newer than current.
func OpenPack(raw []byte, keys []ed25519.PublicKey, current int64) (Pack, error) {
	var p Pack
	if err := json.Unmarshal(raw, &p); err != nil || p.Format != PackFormat {
		return Pack{}, errors.New("av: not a signature pack")
	}
	if err := verify(keys, p.KeyID, p.Signature, p.msg()); err != nil {
		return Pack{}, err
	}
	if p.Version <= current {
		return Pack{}, fmt.Errorf("av: pack version %d not newer than %d (replay refused)", p.Version, current)
	}
	if _, err := NewScanner(p.Rules, p.Hashes); err != nil {
		return Pack{}, err
	}
	return p, nil
}

// OrderFormat names a response order.
const OrderFormat = "ghost.av.order.v1"

// Approval of an order.
type Approval struct {
	Approver string `json:"approver"`
	At       string `json:"at"`
}

// Order asks an agent to quarantine (or restore) one file, after the Blue
// approval: signed by the console, approved by two people other than the
// requester, bound to the agent, the file's digest and an expiry.
type Order struct {
	Format     string     `json:"format"`
	ID         string     `json:"id"`
	Agent      string     `json:"agent"`
	Action     string     `json:"action"` // quarantine, restore
	Path       string     `json:"path"`
	SHA256     string     `json:"sha256"`
	Quarantine string     `json:"quarantine,omitempty"` // ID, for restore
	Alert      string     `json:"alert"`
	Requester  string     `json:"requester"`
	Approvals  []Approval `json:"approvals"`
	Expires    string     `json:"expires"`
	KeyID      string     `json:"key_id"`
	Signature  string     `json:"signature"`
}

func (o Order) msg() []byte { c := o; c.Signature = ""; return message("ghost/av/order/v1\x00", c) }

// SignOrder signs an order (the console's key).
func SignOrder(o Order, priv ed25519.PrivateKey) Order {
	o.Format = OrderFormat
	o.KeyID = audit.KeyIDOf(priv.Public().(ed25519.PublicKey))
	o.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, o.msg()))
	return o
}

// OpenOrder verifies an order for this agent.
func OpenOrder(raw []byte, keys []ed25519.PublicKey, agent string, now time.Time) (Order, error) {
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
	if err != nil || now.After(exp) {
		return Order{}, errors.New("av: order expired")
	}
	seen := map[string]bool{}
	for _, a := range o.Approvals {
		if a.Approver != "" && !strings.EqualFold(a.Approver, o.Requester) {
			seen[strings.ToLower(a.Approver)] = true
		}
	}
	if len(seen) < 2 {
		return Order{}, errors.New("av: an order needs two approvers other than the requester")
	}
	if o.Action == "quarantine" && len(o.SHA256) != 64 {
		return Order{}, errors.New("av: the order names the file's digest")
	}
	return o, nil
}
