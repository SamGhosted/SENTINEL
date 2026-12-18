// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package apicu

import (
	"net/http"
	"strings"
)

// ProtocolConfig is layer 2's policy.
type ProtocolConfig struct {
	Methods      []string // allowed methods (default GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS)
	Hosts        []string // allowed Host values (empty: any); a request for another name is refused
	MaxBody      int      // bytes (must equal the proxy's MaxBody)
	MaxURI       int      // default 4096
	MaxHeaders   int      // default 100
	MaxHeaderLen int      // per value, default 8192
}

// Protocol is layer 2: HTTP conformance and request smuggling.
type Protocol struct {
	C       ProtocolConfig
	methods map[string]bool
	hosts   map[string]bool
}

// NewProtocol builds layer 2.
func NewProtocol(c ProtocolConfig) *Protocol {
	if len(c.Methods) == 0 {
		c.Methods = []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}
	}
	if c.MaxURI <= 0 {
		c.MaxURI = 4096
	}
	if c.MaxHeaders <= 0 {
		c.MaxHeaders = 100
	}
	if c.MaxHeaderLen <= 0 {
		c.MaxHeaderLen = 8192
	}
	if c.MaxBody <= 0 {
		c.MaxBody = 1 << 20
	}
	p := &Protocol{C: c, methods: map[string]bool{}, hosts: map[string]bool{}}
	for _, m := range c.Methods {
		p.methods[strings.ToUpper(m)] = true
	}
	for _, h := range c.Hosts {
		p.hosts[strings.ToLower(h)] = true
	}
	return p
}

func (*Protocol) Level() int   { return 2 }
func (*Protocol) Name() string { return "protocole" }

func validHost(h string) bool {
	if h == "" || len(h) > 255 {
		return false
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte(".-:[]", c) >= 0) {
			return false
		}
	}
	return true
}

func (p *Protocol) Inspect(x *Exchange) Decision {
	r := x.Req
	if !p.methods[r.Method] {
		d := Deny("PROTO-METHOD", "method not allowed: "+r.Method)
		d.Status = http.StatusMethodNotAllowed
		return d
	}
	if r.ProtoMajor < 1 || (r.ProtoMajor == 1 && r.ProtoMinor < 1 && r.Host == "") {
		return Deny("PROTO-VERSION", "HTTP/1.0 without Host")
	}
	if !validHost(r.Host) {
		return Deny("PROTO-HOST", "missing or malformed Host")
	}
	if len(p.hosts) > 0 {
		h := strings.ToLower(r.Host)
		if i := strings.LastIndexByte(h, ':'); i > 0 && !strings.Contains(h[i:], "]") {
			h = h[:i]
		}
		if !p.hosts[h] {
			return Deny("PROTO-HOST-UNKNOWN", "request for a name this site does not serve")
		}
	}
	if len(r.RequestURI) > p.C.MaxURI {
		d := Deny("PROTO-URI-LONG", "request line too long")
		d.Status = http.StatusRequestURITooLong
		return d
	}
	if strings.ContainsAny(r.RequestURI, "\x00\r\n") || strings.Contains(strings.ToLower(r.RequestURI), "%00") {
		return Deny("PROTO-NUL", "control character in the request line")
	}
	if len(x.Body) > p.C.MaxBody {
		d := Deny("PROTO-BODY-LARGE", "request body too large")
		d.Status = http.StatusRequestEntityTooLarge
		return d
	}
	n := 0
	for k, vs := range r.Header {
		n += len(vs)
		for _, v := range vs {
			if len(v) > p.C.MaxHeaderLen {
				return Deny("PROTO-HEADER-LONG", "header value too long: "+k)
			}
		}
	}
	if n > p.C.MaxHeaders {
		return Deny("PROTO-HEADERS-MANY", "too many headers")
	}
	// Request smuggling: front and back ends must agree on where a request ends.
	te := r.TransferEncoding
	if len(te) > 0 && (len(r.Header.Values("Content-Length")) > 0 || r.ContentLength > 0 && te[0] != "chunked") {
		return Deny("PROTO-SMUGGLING-CL-TE", "both Content-Length and Transfer-Encoding")
	}
	if len(te) > 1 || (len(te) == 1 && te[0] != "chunked") {
		return Deny("PROTO-SMUGGLING-TE", "unusual Transfer-Encoding")
	}
	if cl := r.Header.Values("Content-Length"); len(cl) > 1 {
		return Deny("PROTO-SMUGGLING-CL", "several Content-Length headers")
	}
	if r.Method == "GET" || r.Method == "HEAD" {
		if len(x.Body) > 0 {
			return Deny("PROTO-GET-BODY", "body on a GET or HEAD request")
		}
	}
	return Ok()
}
