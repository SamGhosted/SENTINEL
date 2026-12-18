// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package audit

import (
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"io"
	"os"
)

// ChainFormat identifies a chain export (B41).
const ChainFormat = "ghost.chain.v1"

// maxChainProofs bounds the number of proofs a chain export may hold.
const maxChainProofs = 4096

// Chain is the verifiable story of one request: every ledger entry carrying
// its request ID, each with an inclusion proof against a signed checkpoint.
// A third party verifies it offline with the public key alone.
//
// Limit: inclusion proofs show that each listed entry is genuine, not that
// none was left out. The verifier checks that the chain starts at the
// receipt and ends on a terminal step; full completeness needs the ledger
// itself (ghost-verify -dump -mandate).
type Chain struct {
	Format    string           `json:"format"`
	RequestID string           `json:"request_id"`
	Proofs    []InclusionProof `json:"proofs"`
}

// ChainReport summarises a verified chain.
type ChainReport struct {
	RequestID string
	MandateID string
	Steps     []string // event kinds in ledger order
	Complete  bool     // starts at request.received and ends on a terminal step
}

// terminalKinds end a request's story in the orchestrator.
var terminalKinds = map[string]bool{
	"request.denied": true, "request.awaiting_approval": true, "request.stopped": true,
	"execution.finish": true, "execution.failed": true,
	"execution.interrupted": true, "execution.abandoned": true,
}

// ProveRequest builds the chain of requestID from a ledger directory. Every
// matching entry must be covered by a checkpoint (ErrNotCheckpointed
// otherwise): an export must not silently drop its most recent steps.
func ProveRequest(dir, requestID string) (Chain, error) {
	if requestID == "" {
		return Chain{}, fmt.Errorf("audit: empty request ID")
	}
	var found []Entry
	st, err := verifyDir(dir, nil, func(e Entry) error {
		if e.Event.RequestID == requestID {
			if len(found) == maxChainProofs {
				return fmt.Errorf("audit: request %q has more than %d entries", requestID, maxChainProofs)
			}
			found = append(found, e)
		}
		return nil
	})
	if err != nil {
		return Chain{}, err
	}
	if len(found) == 0 {
		return Chain{}, fmt.Errorf("audit: no entry for request %q", requestID)
	}
	c := Chain{Format: ChainFormat, RequestID: requestID}
	for _, e := range found {
		p, err := proveFromState(st, e, e.Seq)
		if err != nil {
			return Chain{}, err
		}
		c.Proofs = append(c.Proofs, p)
	}
	return c, nil
}

// VerifyChain checks every proof, that all entries belong to the chain's
// request and mandate, and that they are in strictly increasing order.
// Errors wrap ErrInvalid.
func VerifyChain(c Chain, keys []ed25519.PublicKey) (ChainReport, error) {
	if c.Format != ChainFormat {
		return ChainReport{}, invalidf("chain: unknown format %q", c.Format)
	}
	if c.RequestID == "" || len(c.Proofs) == 0 || len(c.Proofs) > maxChainProofs {
		return ChainReport{}, invalidf("chain: no request ID or wrong number of proofs")
	}
	rep := ChainReport{RequestID: c.RequestID}
	var last uint64
	for i, p := range c.Proofs {
		if err := VerifyInclusion(p, keys); err != nil {
			return ChainReport{}, invalidf("chain step %d: %v", i+1, err)
		}
		ev := p.Entry.Event
		if ev.RequestID != c.RequestID {
			return ChainReport{}, invalidf("chain step %d belongs to request %q", i+1, ev.RequestID)
		}
		if i == 0 {
			rep.MandateID = ev.MandateID
		} else if ev.MandateID != rep.MandateID {
			return ChainReport{}, invalidf("chain step %d belongs to mandate %q", i+1, ev.MandateID)
		}
		if p.Entry.Seq <= last {
			return ChainReport{}, invalidf("chain step %d is out of order", i+1)
		}
		last = p.Entry.Seq
		rep.Steps = append(rep.Steps, ev.Kind)
	}
	rep.Complete = rep.Steps[0] == "request.received" && terminalKinds[rep.Steps[len(rep.Steps)-1]]
	return rep, nil
}

// UnmarshalJSON bounds the number of proofs before decoding them.
func (c *Chain) UnmarshalJSON(b []byte) error {
	type raw struct {
		Format    string            `json:"format"`
		RequestID string            `json:"request_id"`
		Proofs    []json.RawMessage `json:"proofs"`
	}
	var r raw
	if err := json.Unmarshal(b, &r); err != nil {
		return invalidf("chain: %v", err)
	}
	if len(r.Proofs) > maxChainProofs {
		return invalidf("chain: more than %d proofs", maxChainProofs)
	}
	c.Format, c.RequestID, c.Proofs = r.Format, r.RequestID, make([]InclusionProof, len(r.Proofs))
	for i, p := range r.Proofs {
		if err := c.Proofs[i].UnmarshalJSON(p); err != nil {
			return err
		}
	}
	return nil
}

// maxChainSize bounds an encoded chain export.
const maxChainSize = 64 << 20

// ReadBoundedChain reads a chain export file of at most maxChainSize bytes.
func ReadBoundedChain(path string) ([]byte, error) {
	f, err := os.Open(path) // #nosec G304 -- the path is the user's argument
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, maxChainSize+1))
	if err == nil && len(b) > maxChainSize {
		err = fmt.Errorf("%s: larger than %d bytes", path, maxChainSize)
	}
	return b, err
}
