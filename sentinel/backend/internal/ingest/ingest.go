// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package ingest reads official CAP feeds, converts each alert to the
// SENTINEL format, has it signed by the isolated issuer signer and stores
// the envelope. Only configured feeds are read; nothing is invented.
package ingest

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/SamGhosted/SENTINEL/sentinel/backend/internal/alert"
	"github.com/SamGhosted/SENTINEL/sentinel/backend/internal/store"
)

// Feed is one official CAP source.
type Feed struct {
	Country string
	Lang    string
	URL     string
}

// AuthorityVerifier checks the authority's own XML signature (XML-DSig) on
// a CAP document (implementation: package authority, D46). On success it
// returns the **verified** document, which is then the only content
// ingested; without a verifier (or for an unsigned feed) alerts are marked
// authority_signature_verified = false. Phones never rely on this flag for
// trust: they verify the SENTINEL chain.
type AuthorityVerifier interface {
	VerifyCAP(feed Feed, doc []byte) (verified []byte, ok bool)
}

// Ingestor converts and signs alerts.
type Ingestor struct {
	// Authority, if set, verifies the authority's signature on the source.
	Authority AuthorityVerifier
	Store     store.Store
	Cert      *alert.Cert
	Signer    alert.Signer
	Client    *http.Client
	Now       func() time.Time
}

// Result of one ingestion.
type Result struct {
	Stored, Duplicate, Refused int
	Errors                     []error
}

// IngestDocument handles one CAP document.
func (in *Ingestor) IngestDocument(ctx context.Context, f Feed, doc []byte) (bool, error) {
	verified := false
	if in.Authority != nil {
		if v, ok := in.Authority.VerifyCAP(f, doc); ok {
			// Only what the authority signed is ingested (no wrapping).
			doc, verified = v, true
		}
	}
	a, err := alert.FromCAP(doc, f.Country, f.Lang)
	if err != nil {
		return false, err
	}
	a.Source.AuthoritySignatureVerified = verified
	now := uint64(in.Now().Unix())
	env, err := alert.Envelope(in.Cert, in.Signer, a, now, true)
	if err != nil {
		return false, fmt.Errorf("refused: %w", err)
	}
	return in.Store.SaveAlert(ctx, store.StoredAlert{
		Country:   f.Country,
		SourceKey: a.Source.Sender + "/" + a.Source.Identifier,
		Envelope:  env,
		Expires:   time.Unix(int64(a.Expires), 0),
	})
}

// Poll fetches a feed URL returning one CAP document (or an error).
func (in *Ingestor) Poll(ctx context.Context, f Feed) (Result, error) {
	var r Result
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, f.URL, nil)
	if err != nil {
		return r, err
	}
	resp, err := in.Client.Do(req)
	if err != nil {
		return r, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return r, fmt.Errorf("ingest: %s: HTTP %d", f.URL, resp.StatusCode)
	}
	doc, err := io.ReadAll(io.LimitReader(resp.Body, alert.MaxCAPSize+1))
	if err != nil {
		return r, err
	}
	if len(doc) > alert.MaxCAPSize {
		return r, errors.New("ingest: document too large")
	}
	ok, err := in.IngestDocument(ctx, f, doc)
	switch {
	case err != nil:
		r.Refused++
		r.Errors = append(r.Errors, err)
	case ok:
		r.Stored++
	default:
		r.Duplicate++
	}
	return r, nil
}
