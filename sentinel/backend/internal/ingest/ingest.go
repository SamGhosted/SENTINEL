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

// Ingestor converts and signs alerts.
type Ingestor struct {
	Store  store.Store
	Cert   *alert.Cert
	Signer alert.Signer
	Client *http.Client
	Now    func() time.Time
}

// Result of one ingestion.
type Result struct {
	Stored, Duplicate, Refused int
	Errors                     []error
}

// IngestDocument handles one CAP document.
func (in *Ingestor) IngestDocument(ctx context.Context, f Feed, doc []byte) (bool, error) {
	a, err := alert.FromCAP(doc, f.Country, f.Lang)
	if err != nil {
		return false, err
	}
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
