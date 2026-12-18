// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package trust

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/digitorus/pkcs7"
	"github.com/digitorus/timestamp"
)

// Stamp is a verified RFC 3161 time-stamp token.
type Stamp struct {
	Time      time.Time `json:"time"`
	Authority string    `json:"authority"` // signer of the token
	Policy    string    `json:"policy"`
	Serial    string    `json:"serial"`
	Digest    string    `json:"sha256"`
	Qualified bool      `json:"-"`
}

// TSAClient asks a time-stamping authority for tokens.
type TSAClient struct {
	URL    string
	Client *http.Client
	Roots  *x509.CertPool // to verify the authority's certificate; nil: system roots
}

// Request time-stamps data: only its SHA-256 leaves GHOST, never the data.
func (c *TSAClient) Request(ctx context.Context, data []byte) ([]byte, Stamp, error) {
	req, err := timestamp.CreateRequest(bytes.NewReader(data), &timestamp.RequestOptions{Hash: crypto.SHA256, Certificates: true})
	if err != nil {
		return nil, Stamp{}, err
	}
	hc := c.Client
	if hc == nil {
		hc = &http.Client{Timeout: 30 * time.Second}
	}
	hr, _ := http.NewRequestWithContext(ctx, http.MethodPost, c.URL, bytes.NewReader(req))
	hr.Header.Set("Content-Type", "application/timestamp-query")
	resp, err := hc.Do(hr)
	if err != nil {
		return nil, Stamp{}, fmt.Errorf("tsa: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, Stamp{}, fmt.Errorf("tsa: authority answered %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, Stamp{}, err
	}
	st, err := Verify(raw, data, c.Roots, time.Now())
	return raw, st, err
}

// Verify checks a token (DER time-stamp response or token) against the data.
// The CMS signature of EVERY signer is verified together with that very
// signer's certificate chain (time-stamping usage, at the stamping time):
// a token cannot pair a genuine authority certificate with a signature
// made by another key.
func Verify(token, data []byte, roots *x509.CertPool, now time.Time) (Stamp, error) {
	ts, err := timestamp.ParseResponse(token)
	if err != nil {
		if ts, err = timestamp.Parse(token); err != nil {
			return Stamp{}, fmt.Errorf("tsa: not a valid signed time-stamp: %w", err)
		}
	}
	sum := sha256.Sum256(data)
	if ts.HashAlgorithm != crypto.SHA256 || !bytes.Equal(ts.HashedMessage, sum[:]) {
		return Stamp{}, errors.New("tsa: the token does not cover this data")
	}
	p7, err := pkcs7.Parse(ts.RawToken)
	if err != nil {
		return Stamp{}, fmt.Errorf("tsa: token: %w", err)
	}
	signer := p7.GetOnlySigner()
	if signer == nil {
		return Stamp{}, errors.New("tsa: the token must have exactly one signer, with its certificate")
	}
	inter := x509.NewCertPool()
	for _, c := range p7.Certificates {
		inter.AddCert(c)
	}
	// Judged at the stamping time: a token stays valid after the
	// authority's certificate expires, as long as it was valid then.
	if err := p7.VerifyWithOpts(x509.VerifyOptions{Roots: roots, Intermediates: inter, CurrentTime: ts.Time,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping}}); err != nil {
		return Stamp{}, fmt.Errorf("tsa: signature or authority not trusted: %w", err)
	}
	if ts.Time.After(now.Add(5 * time.Minute)) {
		return Stamp{}, errors.New("tsa: token dated in the future")
	}
	return Stamp{Time: ts.Time.UTC(), Authority: signer.Subject.String(), Policy: ts.Policy.String(),
		Serial: ts.SerialNumber.Text(16), Digest: fmt.Sprintf("%x", sum)}, nil
}
