// Package ownership implements GHOST's proofs of ownership (architecture
// §3.2): verification tokens, DNS TXT and .well-known verifiers, and the
// periodic re-verification that suspends mandates when a proof disappears.
package ownership

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
)

const (
	// DefaultValidity is how long a successful verification stays valid when a
	// verifier has no explicit Validity.
	DefaultValidity = 24 * time.Hour

	tokenBytes = 32
)

var (
	ErrInvalidToken      = errors.New("ownership: invalid verification token")
	ErrWrongAssetKind    = errors.New("ownership: asset kind not supported by this method")
	ErrInvalidIdentity   = errors.New("ownership: invalid asset identifier")
	ErrTokenNotFound     = errors.New("ownership: verification token not found")
	ErrInsecureScheme    = errors.New("ownership: https is required")
	ErrCrossHostRedirect = errors.New("ownership: redirect to another host refused")
	ErrTooManyRedirects  = errors.New("ownership: too many redirects")
	ErrResponseTooLarge  = errors.New("ownership: response too large")
	ErrUnexpectedStatus  = errors.New("ownership: unexpected HTTP status")
)

// Verifier checks one ownership proof method. On failure it returns a proof
// with Valid == false (same AssetID, Method and ExpectedValue) together with a
// non-nil error describing why; on success the error is nil.
type Verifier interface {
	Verify(ctx context.Context, asset model.Asset, token string) (model.OwnershipProof, error)
}

// NewToken returns 32 bytes from crypto/rand encoded as unpadded base64url.
func NewToken() (string, error) {
	b := make([]byte, tokenBytes)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("ownership: generating token: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// checkToken rejects anything that is not a well-formed token. This matters:
// an empty token would be "contained" in every response.
func checkToken(token string) error {
	b, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil || len(b) != tokenBytes {
		return ErrInvalidToken
	}
	return nil
}

func failed(asset model.Asset, method model.ProofMethod, token string, err error) (model.OwnershipProof, error) {
	return model.OwnershipProof{AssetID: asset.ID, Method: method, ExpectedValue: token}, err
}

func succeeded(asset model.Asset, method model.ProofMethod, token string, now time.Time, validity time.Duration) model.OwnershipProof {
	if validity <= 0 {
		validity = DefaultValidity
	}
	now = now.UTC()
	return model.OwnershipProof{
		AssetID:       asset.ID,
		Method:        method,
		ExpectedValue: token,
		VerifiedAt:    now,
		ExpiresAt:     now.Add(validity),
		Valid:         true,
	}
}

func clock(f func() time.Time) time.Time {
	if f != nil {
		return f()
	}
	return time.Now()
}

// normalizeHostname lower-cases a DNS name, strips a trailing dot and checks
// that it is a plain hostname (no wildcard, no IP literal, valid labels).
func normalizeHostname(s string) (string, error) {
	s = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")
	if s == "" || len(s) > 253 || net.ParseIP(s) != nil {
		return "", ErrInvalidIdentity
	}
	for _, label := range strings.Split(s, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", ErrInvalidIdentity
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
				return "", ErrInvalidIdentity
			}
		}
	}
	return s, nil
}
