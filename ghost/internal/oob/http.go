// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package oob

import (
	"io"
	"net/http"
)

// defaultMaxBody bounds how much of an incoming request body is read before it
// is discarded. The body is never retained; this only lets the receiver note
// that one was present without being flooded.
const defaultMaxBody = 8 << 10

// HTTPReceiver records HTTP(S) callbacks to witness names under the instance
// domain. It is a receiver, not a service: it returns a fixed, empty,
// non-actionable response and never echoes anything from the request.
type HTTPReceiver struct {
	reg     *Registry
	domain  string
	https   bool
	maxBody int64
}

// NewHTTPReceiver builds a receiver for the instance domain. https marks
// whether the listener is TLS-wrapped (only the recorded protocol differs).
func NewHTTPReceiver(reg *Registry, domain string, https bool) *HTTPReceiver {
	return &HTTPReceiver{reg: reg, domain: domain, https: https, maxBody: defaultMaxBody}
}

// ServeHTTP implements http.Handler. It records the interaction (if the Host
// carries a minted token) and answers 204 with no body. If the interaction
// cannot be recorded, it answers nothing and closes (fail closed): a hijack
// closes the connection without a response.
func (h *HTTPReceiver) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Drain a bounded prefix of the body so we can note its presence, then
	// discard it. The content is never read into a retained value (§13).
	present, n := drainBounded(r.Body, h.maxBody)

	proto := ProtoHTTP
	if h.https {
		proto = ProtoHTTPS
	}
	recorded := false
	if tok, ok := extractToken(hostOnly(r.Host), h.domain); ok {
		recorded = h.reg.Record(Interaction{
			Token: tok, Protocol: proto, Source: clientIP(r.RemoteAddr),
			Name: hostOnly(r.Host), Path: r.URL.Path, BodyPresent: present, BodyBytes: n,
		})
	}
	if !recorded {
		// Nothing was logged: stay silent (fail closed). Close the connection
		// without writing a response rather than act as a generic endpoint.
		if hj, ok := w.(http.Hijacker); ok {
			if conn, _, err := hj.Hijack(); err == nil {
				_ = conn.Close()
				return
			}
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	// Fixed, empty, non-actionable acknowledgement.
	w.Header().Set("Content-Length", "0")
	w.WriteHeader(http.StatusNoContent)
}

// drainBounded reads up to max bytes from body, discards them, and reports
// whether any byte was present and how many were read (capped at max).
func drainBounded(body io.ReadCloser, max int64) (present bool, n int) {
	if body == nil {
		return false, 0
	}
	defer func() { _ = body.Close() }()
	read, _ := io.Copy(io.Discard, io.LimitReader(body, max))
	return read > 0, int(read)
}

// clientIP strips the port from a RemoteAddr, keeping only the address.
func clientIP(remote string) string {
	return hostOnly(remote)
}
