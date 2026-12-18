// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package ownership

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
)

const (
	// DefaultValidity is how long a successful verification stays valid when a
	// verifier has no explicit Validity.
	DefaultValidity = 24 * time.Hour
	// MaxValidity is the ceiling an administrator-configured validity can
	// never exceed (D17); same value as policy.MaxProofTTL.
	MaxValidity = 720 * time.Hour

	tokenBytes = 32

	// TokenPrefix may precede the token in a TXT record or .well-known line.
	TokenPrefix = "ghost-verification="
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

// matchToken reports whether value is exactly the token, optionally preceded
// by TokenPrefix and surrounded by whitespace. A record or line that merely
// contains the token among other data does not match, so neither a truncated
// token nor one embedded in unrelated content counts as a proof. The
// comparison runs in constant time.
func matchToken(value, token string) bool {
	v := strings.TrimSpace(value)
	v = strings.TrimPrefix(v, TokenPrefix)
	return subtle.ConstantTimeCompare([]byte(v), []byte(token)) == 1
}

// CheckValidity refuses a configured proof validity outside [0, MaxValidity]
// (zero means DefaultValidity). Call it where the administrator's value is
// loaded; succeeded additionally caps as a last defense.
func CheckValidity(d time.Duration) error {
	if d < 0 || d > MaxValidity {
		return fmt.Errorf("ownership: proof validity %v outside [0, %v]", d, MaxValidity)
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
	if validity > MaxValidity {
		validity = MaxValidity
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
// that it is a plain ASCII hostname (no wildcard, no IP literal, valid labels).
// Internationalised names must be given in A-label form (xn--…). Non-ASCII
// input is refused before lower-casing: strings.ToLower maps some non-ASCII
// runes to ASCII (U+212A KELVIN SIGN → "k"), which would verify a name other
// than the one stored on the asset.
func normalizeHostname(s string) (string, error) {
	s = strings.TrimSpace(s)
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return "", ErrInvalidIdentity
		}
	}
	s = strings.TrimSuffix(strings.ToLower(s), ".")
	if s == "" || len(s) > 253 || net.ParseIP(s) != nil {
		return "", ErrInvalidIdentity
	}
	labels := strings.Split(s, ".")
	// The last label must start with a letter: no TLD is numeric, and this
	// refuses names that some resolvers (inet_aton) read as IPv4 addresses,
	// such as "2130706433" or "0x7f.1".
	if tld := labels[len(labels)-1]; tld == "" || tld[0] < 'a' || tld[0] > 'z' {
		return "", ErrInvalidIdentity
	}
	for _, label := range labels {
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
