// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package apispec reads an API description (OpenAPI 3, Swagger 2 or a Postman
// collection) and turns it into an inventory of endpoints and a test plan
// (E28). It reads a document the operator supplies; it never reaches the
// network. The plan feeds the existing engines (webcheck, active) with the
// paths and parameters to look at, so the active checks stay bounded to what
// was declared.
package apispec

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/goccy/go-yaml"
)

// MaxDoc bounds an API document.
const MaxDoc = 16 << 20

// Endpoint is one operation of the API.
type Endpoint struct {
	Method string `json:"method"` // GET, POST…
	Path   string `json:"path"`   // /users/{id}
	// Secured is true when the operation declares an authentication
	// requirement (security). An endpoint that declares none is a candidate
	// for broken authentication / function-level authorization.
	Secured bool `json:"secured"`
	// IDParams are path parameters that look like an object identifier
	// ({id}, {userId}, {uuid}…): candidates for BOLA/IDOR.
	IDParams []string `json:"id_params,omitempty"`
	// QueryParams are the query parameter names declared on the operation.
	QueryParams []string `json:"query_params,omitempty"`
}

// Inventory is what a document describes.
type Inventory struct {
	Format    string     `json:"format"` // openapi3, swagger2, postman
	Title     string     `json:"title,omitempty"`
	BasePath  string     `json:"base_path,omitempty"`
	Endpoints []Endpoint `json:"endpoints"`
}

// Parse reads an OpenAPI/Swagger (JSON or YAML) or Postman (JSON) document.
func Parse(raw []byte) (Inventory, error) {
	if len(raw) == 0 || len(raw) > MaxDoc {
		return Inventory{}, fmt.Errorf("apispec: document empty or larger than %d bytes", MaxDoc)
	}
	// Normalise YAML to JSON; a JSON document is already valid YAML.
	j, err := yaml.YAMLToJSON(raw)
	if err != nil {
		j = raw // fall back to the bytes as given (already JSON)
	}
	var probe struct {
		OpenAPI string          `json:"openapi"`
		Swagger string          `json:"swagger"`
		Info    json.RawMessage `json:"info"`
		Item    json.RawMessage `json:"item"` // Postman
	}
	if err := json.Unmarshal(j, &probe); err != nil {
		return Inventory{}, fmt.Errorf("apispec: not a JSON or YAML document: %w", err)
	}
	switch {
	case strings.HasPrefix(probe.OpenAPI, "3"):
		return parseOpenAPI(j, "openapi3")
	case strings.HasPrefix(probe.Swagger, "2"):
		return parseOpenAPI(j, "swagger2")
	case probe.Item != nil:
		return parsePostman(j)
	}
	return Inventory{}, fmt.Errorf("apispec: unrecognised document (not OpenAPI 3, Swagger 2 or Postman)")
}

// idParamRe-like: a path/parameter name that looks like an object id.
func looksLikeID(name string) bool {
	n := strings.ToLower(strings.Trim(name, "{}:"))
	for _, s := range []string{"id", "uuid", "guid", "key", "ref", "slug", "number", "num", "code"} {
		if n == s || strings.HasSuffix(n, s) {
			return true
		}
	}
	return false
}

// TestPlan turns the inventory into declarations for the existing engines:
// the distinct paths to review, and the "path:param" entries to test for a
// time-based SQL injection on query parameters. Paths with templated
// segments are kept as-is for the inventory; the SQL-time targets use only
// paths without templates (a concrete path the engine can request).
type TestPlan struct {
	Paths      []string `json:"paths"`
	SQLTime    []string `json:"sqltime"`     // "path:param"
	BOLAReview []string `json:"bola_review"` // endpoints to review by hand for BOLA/IDOR
	NoAuth     []string `json:"no_auth"`     // endpoints declaring no authentication
}

// Plan builds a TestPlan from the inventory.
func (inv Inventory) Plan() TestPlan {
	var p TestPlan
	pathSet := map[string]bool{}
	for _, e := range inv.Endpoints {
		full := joinPath(inv.BasePath, e.Path)
		if !strings.ContainsAny(full, "{}") && !pathSet[full] {
			pathSet[full] = true
			p.Paths = append(p.Paths, full)
			for _, q := range e.QueryParams {
				p.SQLTime = append(p.SQLTime, full+":"+q)
			}
		}
		if len(e.IDParams) > 0 {
			p.BOLAReview = append(p.BOLAReview, e.Method+" "+full)
		}
		if !e.Secured {
			p.NoAuth = append(p.NoAuth, e.Method+" "+full)
		}
	}
	sort.Strings(p.Paths)
	sort.Strings(p.SQLTime)
	sort.Strings(p.BOLAReview)
	sort.Strings(p.NoAuth)
	return p
}

func joinPath(base, path string) string {
	base = strings.TrimRight(base, "/")
	if path == "" {
		return base
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	return base + path
}
