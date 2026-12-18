// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package apicu

import (
	"bytes"
	"encoding/json"
	"io"
	"mime"
	"strings"
	"time"
)

// Route declares what an API accepts (positive security model).
type Route struct {
	Method       string   `json:"method"`        // "" = any
	Path         string   `json:"path"`          // "/api/orders/{id}" or prefix "/static/*"
	ContentTypes []string `json:"content_types"` // for requests with a body
	MaxBody      int      `json:"max_body"`
	Rate         float64  `json:"rate"` // requests per second per address on this route (0: none)
	Burst        float64  `json:"burst"`
}

// APIConfig is layer 5's policy.
type APIConfig struct {
	Routes []Route `json:"routes"`
	// Strict refuses any request that matches no declared route.
	Strict       bool `json:"strict"`
	JSONMaxDepth int  `json:"json_max_depth"` // default 32
	JSONMaxKeys  int  `json:"json_max_keys"`  // default 10000
}

// API is layer 5.
type API struct {
	C    APIConfig
	lims []*Limiter
	Now  func() time.Time
}

// NewAPI builds layer 5.
func NewAPI(c APIConfig) *API {
	if c.JSONMaxDepth <= 0 {
		c.JSONMaxDepth = 32
	}
	if c.JSONMaxKeys <= 0 {
		c.JSONMaxKeys = 10000
	}
	a := &API{C: c, Now: time.Now}
	for _, r := range c.Routes {
		var l *Limiter
		if r.Rate > 0 {
			b := r.Burst
			if b < 1 {
				b = r.Rate * 2
			}
			l = NewLimiter(r.Rate, b, 100000)
		}
		a.lims = append(a.lims, l)
	}
	return a
}

func (*API) Level() int   { return 5 }
func (*API) Name() string { return "api" }

func matchPath(pattern, path string) bool {
	if strings.HasSuffix(pattern, "/*") {
		return strings.HasPrefix(path, strings.TrimSuffix(pattern, "*")) || path == strings.TrimSuffix(pattern, "/*")
	}
	ps, xs := strings.Split(strings.Trim(pattern, "/"), "/"), strings.Split(strings.Trim(path, "/"), "/")
	if len(ps) != len(xs) {
		return false
	}
	for i := range ps {
		if strings.HasPrefix(ps[i], "{") && strings.HasSuffix(ps[i], "}") {
			if xs[i] == "" {
				return false
			}
			continue
		}
		if ps[i] != xs[i] {
			return false
		}
	}
	return true
}

// jsonShape checks depth and key count without building the document.
func jsonShape(b []byte, maxDepth, maxKeys int) string {
	dec := json.NewDecoder(bytes.NewReader(b))
	depth, keys := 0, 0
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return "invalid JSON"
		}
		switch v := tok.(type) {
		case json.Delim:
			if v == '{' || v == '[' {
				depth++
				if depth > maxDepth {
					return "JSON nested too deep"
				}
			} else {
				depth--
			}
		case string:
			if dec.More() || depth > 0 {
				keys++
				if keys > maxKeys*2 {
					return "JSON with too many members"
				}
			}
		}
	}
	if dec.More() {
		return "trailing data after JSON"
	}
	return ""
}

func (a *API) Inspect(x *Exchange) Decision {
	r := x.Req
	var route *Route
	idx := -1
	for i := range a.C.Routes {
		rt := &a.C.Routes[i]
		if (rt.Method == "" || strings.EqualFold(rt.Method, r.Method)) && matchPath(rt.Path, r.URL.Path) {
			route, idx = rt, i
			break
		}
	}
	if route == nil {
		if a.C.Strict {
			d := Deny("API-UNDECLARED", "route not declared for this API")
			d.Status = 404
			return d
		}
		return a.jsonCheck(x, r.Header.Get("Content-Type"))
	}
	if l := a.lims[idx]; l != nil && !l.Allow(x.Client.String(), a.Now()) {
		d := Deny("API-RATE", "too many requests on "+route.Path)
		d.Status = 429
		return d
	}
	if len(x.Body) > 0 {
		if route.MaxBody > 0 && len(x.Body) > route.MaxBody {
			d := Deny("API-BODY-LARGE", "body larger than declared for "+route.Path)
			d.Status = 413
			return d
		}
		ct := r.Header.Get("Content-Type")
		if len(route.ContentTypes) > 0 {
			mt, _, _ := mime.ParseMediaType(ct)
			ok := false
			for _, want := range route.ContentTypes {
				if strings.EqualFold(mt, want) {
					ok = true
				}
			}
			if !ok {
				d := Deny("API-CONTENT-TYPE", "content type not declared: "+mt)
				d.Status = 415
				return d
			}
		}
		return a.jsonCheck(x, ct)
	}
	return Ok()
}

func (a *API) jsonCheck(x *Exchange, ct string) Decision {
	if len(x.Body) == 0 {
		return Ok()
	}
	mt, _, _ := mime.ParseMediaType(ct)
	if mt == "application/json" || strings.HasSuffix(mt, "+json") {
		if why := jsonShape(x.Body, a.C.JSONMaxDepth, a.C.JSONMaxKeys); why != "" {
			return Deny("API-JSON", why)
		}
	}
	return Ok()
}
