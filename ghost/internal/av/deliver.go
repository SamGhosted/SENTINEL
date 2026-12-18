// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package av

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/SamGhosted/SENTINEL/ghost/internal/pqtls"
	"io"
	"math/big"
	"net/http"
	"os"
	"sync"
	"time"
)

// Transport delivers records to GHOST Blue and returns the identifiers the
// collector acknowledged. A record not returned stays in the outbox.
type Transport interface {
	Send(ctx context.Context, recs []Record) (acked []string, err error)
	// Acknowledged tells whether the answer comes from the collector (true)
	// or only from the network transport (false: syslog).
	Acknowledged() bool
}

// HTTPSTransport posts to the agent connector of GHOST Blue (mutual TLS):
// the answer lists the identifiers the collector has handled.
type HTTPSTransport struct {
	URL    string // https://ghost.example:6515/v1/agent/events
	Client *http.Client
}

// NewHTTPSTransport builds the transport: the CA that issued GHOST's
// certificate (pinned: the system roots are not used) and the agent's
// client certificate and key.
func NewHTTPSTransport(url, caFile, certFile, keyFile string) (*HTTPSTransport, error) {
	pem, err := os.ReadFile(caFile) // #nosec G304 -- the administrator's file
	if err != nil {
		return nil, fmt.Errorf("GHOST CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, errors.New("GHOST CA: no certificate found")
	}
	if _, err := tls.LoadX509KeyPair(certFile, keyFile); err != nil {
		return nil, fmt.Errorf("agent certificate: %w", err)
	}
	// The certificate is read again when its file changes: a renewed
	// certificate (B6) is used without restarting the agent.
	cc := &certCache{cert: certFile, key: keyFile}
	tc := pqtls.Strict(&tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool, GetClientCertificate: cc.get})
	return &HTTPSTransport{URL: url, Client: &http.Client{Timeout: 60 * time.Second,
		Transport: &http.Transport{TLSClientConfig: tc, Proxy: nil, TLSHandshakeTimeout: 10 * time.Second}}}, nil
}

// Acknowledged implements Transport.
func (*HTTPSTransport) Acknowledged() bool { return true }

// Send implements Transport.
func (t *HTTPSTransport) Send(ctx context.Context, recs []Record) ([]string, error) {
	evs := make([]json.RawMessage, 0, len(recs))
	for _, r := range recs {
		evs = append(evs, r.Event)
	}
	body, err := json.Marshal(map[string]any{"records": evs})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.URL, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := t.Client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GHOST answered %d: %s", resp.StatusCode, bytes.TrimSpace(raw))
	}
	var ack struct {
		Accepted []string `json:"accepted"`
	}
	if err := json.Unmarshal(raw, &ack); err != nil {
		return nil, fmt.Errorf("unreadable acknowledgement: %w", err)
	}
	return ack.Accepted, nil
}

// SyslogTransport sends to the syslog input (no acknowledgement: a record
// is considered delivered once the bytes are written, over TCP or TLS; over
// UDP nothing is known). Kept for existing installations: the agent
// connector should be preferred.
type SyslogTransport struct{ Syslog Syslog }

// Acknowledged implements Transport.
func (SyslogTransport) Acknowledged() bool { return false }

// Send implements Transport.
func (t SyslogTransport) Send(_ context.Context, recs []Record) ([]string, error) {
	lines := make([]string, 0, len(recs))
	ids := make([]string, 0, len(recs))
	for _, r := range recs {
		lines = append(lines, t.Syslog.Line(r.Severity, r.Line, r.Queued))
		ids = append(ids, r.ID)
	}
	if err := t.Syslog.Send(lines); err != nil {
		return nil, err
	}
	return ids, nil
}

// NewEventID returns a stable, unique identifier for one event.
func NewEventID() string {
	var b [12]byte
	_, _ = rand.Read(b[:])
	return "ga-" + hex.EncodeToString(b[:])
}

// Backoff is the wait before the next attempt after n consecutive
// failures: exponential from 1 s to 5 min, with full jitter (a fleet of
// agents coming back after a cut does not hit GHOST at the same instant).
func Backoff(n int) time.Duration {
	ceil := time.Second << min(n, 9) // 1 s … 512 s
	ceil = min(ceil, 5*time.Minute)
	j, err := rand.Int(rand.Reader, big.NewInt(int64(ceil)))
	if err != nil {
		return ceil
	}
	return time.Duration(j.Int64()) + 500*time.Millisecond
}

// Flush sends the outbox in batches until it is empty or a send fails.
func Flush(ctx context.Context, o *Outbox, t Transport, batch int) (sent int, err error) {
	if batch <= 0 {
		batch = 500
	}
	for ctx.Err() == nil {
		recs := o.Peek(batch)
		if len(recs) == 0 {
			return sent, nil
		}
		acked, err := t.Send(ctx, recs)
		if err != nil {
			return sent, err
		}
		if err := o.Ack(acked); err != nil {
			return sent, err
		}
		if len(acked) == 0 {
			return sent, errors.New("the collector acknowledged nothing")
		}
		sent += len(acked)
	}
	return sent, ctx.Err()
}

// Version of the agent, reported by its heartbeat.
const Version = "0.2.0"

type certCache struct {
	mu        sync.Mutex
	cert, key string
	mod       time.Time
	c         *tls.Certificate
}

func (cc *certCache) get(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
	cc.mu.Lock()
	defer cc.mu.Unlock()
	st, err := os.Stat(cc.cert)
	if err != nil {
		return nil, err
	}
	if cc.c == nil || !st.ModTime().Equal(cc.mod) {
		c, err := tls.LoadX509KeyPair(cc.cert, cc.key)
		if err != nil {
			if cc.c != nil {
				return cc.c, nil // keep the previous one while a renewal is half written
			}
			return nil, err
		}
		cc.c, cc.mod = &c, st.ModTime()
	}
	return cc.c, nil
}
