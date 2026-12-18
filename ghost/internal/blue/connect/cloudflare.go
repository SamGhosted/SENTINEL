// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package connect

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// FormatCloudflare is one line of Cloudflare Logpush, "HTTP requests"
// dataset (JSON lines). Behind Cloudflare, the origin server's own access
// log only sees Cloudflare's addresses; this log carries the real visitor
// address and Cloudflare's own security decision. Audit AUD-04.
//
// Fields read (the Logpush job must include them): ClientIP,
// ClientRequestHost, ClientRequestMethod, ClientRequestURI,
// ClientRequestUserAgent, EdgeResponseStatus, EdgeStartTimestamp (RFC 3339,
// Unix seconds or Unix nanoseconds), and optionally SecurityAction or
// WAFAction, RayID.
const FormatCloudflare Format = "cloudflare"

type cloudflareLine struct {
	ClientIP               string          `json:"ClientIP"`
	ClientRequestHost      string          `json:"ClientRequestHost"`
	ClientRequestMethod    string          `json:"ClientRequestMethod"`
	ClientRequestURI       string          `json:"ClientRequestURI"`
	ClientRequestUserAgent string          `json:"ClientRequestUserAgent"`
	EdgeResponseStatus     int             `json:"EdgeResponseStatus"`
	EdgeStartTimestamp     json.RawMessage `json:"EdgeStartTimestamp"`
	SecurityAction         string          `json:"SecurityAction"`
	WAFAction              string          `json:"WAFAction"`
	RayID                  string          `json:"RayID"`
}

func cloudflareTime(raw json.RawMessage) (time.Time, bool) {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		t, err := time.Parse(time.RFC3339Nano, s)
		return t, err == nil
	}
	var n json.Number
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if dec.Decode(&n) != nil {
		return time.Time{}, false
	}
	v, err := strconv.ParseInt(n.String(), 10, 64)
	if err != nil || v <= 0 {
		return time.Time{}, false
	}
	if v > 1e14 { // nanoseconds
		return time.Unix(0, v), true
	}
	return time.Unix(v, 0), true
}

// adaptCloudflare converts one Logpush line. The host is the configured
// one when set (an asset of the mandate), else the requested host.
func adaptCloudflare(raw []byte, c Context) ([]byte, bool) {
	var l cloudflareLine
	if err := json.Unmarshal(raw, &l); err != nil || l.ClientRequestMethod == "" || l.ClientRequestURI == "" {
		return nil, false
	}
	src, err := netip.ParseAddr(l.ClientIP)
	if err != nil {
		return nil, false
	}
	t, ok := cloudflareTime(l.EdgeStartTimestamp)
	if !ok {
		return nil, false
	}
	host := c.Host
	if host == "" {
		host = strings.ToLower(l.ClientRequestHost)
	}
	if host == "" || l.EdgeResponseStatus < 100 || l.EdgeResponseStatus > 599 {
		return nil, false
	}
	status := strconv.Itoa(l.EdgeResponseStatus)
	path := l.ClientRequestURI
	if i := strings.IndexByte(path, '?'); i >= 0 {
		path = path[:i]
	}
	if len(path) > 200 {
		path = path[:200]
	}
	outcome := "success"
	if l.EdgeResponseStatus >= 400 {
		outcome = "failure"
	}
	attrs := map[string]string{"http_method": token(l.ClientRequestMethod), "http_path": path, "http_status": status,
		"http_status_class": status[:1] + "xx", "edge": "cloudflare"}
	if cls := webClass(l.ClientRequestURI, l.ClientRequestUserAgent); cls != "" {
		attrs["web_class"] = cls
	}
	if ua := l.ClientRequestUserAgent; ua != "" {
		if len(ua) > 160 {
			ua = ua[:160]
		}
		attrs["user_agent"] = ua
	}
	act := l.SecurityAction
	if act == "" {
		act = l.WAFAction
	}
	if act != "" && act != "unknown" {
		// Cloudflare's own decision: a blocked request is still an attempt
		// (it counts for the rules), and the alert can say it was blocked.
		attrs["edge_action"] = token(act)
	}
	id := ""
	if l.RayID != "" && len(l.RayID) <= 64 {
		id = "cf-" + token(l.RayID)
	}
	return v1{ID: id, Time: stamp(t), Kind: "network", Action: "http.request", Outcome: outcome, Host: host,
		SrcIP: src.String(), Attrs: attrs}.marshal()
}
