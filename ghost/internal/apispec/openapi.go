// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package apispec

import (
	"encoding/json"
	"sort"
	"strings"
)

// parseOpenAPI reads an OpenAPI 3 or Swagger 2 document (already JSON).
func parseOpenAPI(j []byte, format string) (Inventory, error) {
	var doc struct {
		Info struct {
			Title string `json:"title"`
		} `json:"info"`
		BasePath string                                `json:"basePath"` // Swagger 2
		Security []map[string][]string                 `json:"security"` // document-wide
		Paths    map[string]map[string]json.RawMessage `json:"paths"`
	}
	if err := json.Unmarshal(j, &doc); err != nil {
		return Inventory{}, err
	}
	globalSecured := len(doc.Security) > 0
	inv := Inventory{Format: format, Title: doc.Info.Title, BasePath: doc.BasePath}
	var paths []string
	for p := range doc.Paths {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, path := range paths {
		// A path must start with "/" (OpenAPI 3, Swagger 2): an empty or
		// relative key would become an endpoint without a path, and a
		// target the plan could not address. It is skipped.
		if !strings.HasPrefix(path, "/") {
			continue
		}
		var pathParams []string
		for _, seg := range strings.Split(path, "/") {
			if strings.HasPrefix(seg, "{") && strings.HasSuffix(seg, "}") && looksLikeID(seg) {
				pathParams = append(pathParams, strings.Trim(seg, "{}"))
			}
		}
		for method, raw := range doc.Paths[path] {
			m := strings.ToUpper(method)
			if !isHTTPMethod(m) {
				continue
			}
			var op struct {
				Security   []map[string][]string `json:"security"`
				Parameters []struct {
					Name string `json:"name"`
					In   string `json:"in"`
				} `json:"parameters"`
			}
			_ = json.Unmarshal(raw, &op)
			secured := globalSecured
			if op.Security != nil { // an operation may override (even to none)
				secured = len(op.Security) > 0
			}
			var query []string
			for _, pr := range op.Parameters {
				if pr.In == "query" && pr.Name != "" {
					query = append(query, pr.Name)
				}
			}
			inv.Endpoints = append(inv.Endpoints, Endpoint{
				Method: m, Path: path, Secured: secured,
				IDParams: pathParams, QueryParams: query,
			})
		}
	}
	sortEndpoints(inv.Endpoints)
	return inv, nil
}

func isHTTPMethod(m string) bool {
	switch m {
	case "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE":
		return true
	}
	return false
}

func sortEndpoints(es []Endpoint) {
	sort.Slice(es, func(i, j int) bool {
		if es[i].Path != es[j].Path {
			return es[i].Path < es[j].Path
		}
		return es[i].Method < es[j].Method
	})
}
