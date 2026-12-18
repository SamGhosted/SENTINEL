// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package apispec

import (
	"encoding/json"
	"strings"
)

// parsePostman reads a Postman collection (v2.x). It walks nested item
// folders and keeps each request's method and path.
func parsePostman(j []byte) (Inventory, error) {
	var doc struct {
		Info struct {
			Name string `json:"name"`
		} `json:"info"`
		Item json.RawMessage `json:"item"`
	}
	if err := json.Unmarshal(j, &doc); err != nil {
		return Inventory{}, err
	}
	inv := Inventory{Format: "postman", Title: doc.Info.Name}
	walkPostman(doc.Item, &inv)
	sortEndpoints(inv.Endpoints)
	return inv, nil
}

func walkPostman(raw json.RawMessage, inv *Inventory) {
	var items []struct {
		Item    json.RawMessage `json:"item"` // a folder
		Request *struct {
			Method string `json:"method"`
			URL    struct {
				Raw   string          `json:"raw"`
				Path  json.RawMessage `json:"path"`
				Query []struct {
					Key string `json:"key"`
				} `json:"query"`
			} `json:"url"`
			Auth json.RawMessage `json:"auth"`
		} `json:"request"`
	}
	if json.Unmarshal(raw, &items) != nil {
		return
	}
	for _, it := range items {
		if it.Item != nil {
			walkPostman(it.Item, inv)
		}
		if it.Request == nil || it.Request.Method == "" {
			continue
		}
		path := postmanPath(it.Request.URL.Path, it.Request.URL.Raw)
		var pathParams, query []string
		for _, seg := range strings.Split(path, "/") {
			if strings.HasPrefix(seg, ":") && looksLikeID(seg) {
				pathParams = append(pathParams, strings.TrimPrefix(seg, ":"))
			}
		}
		for _, q := range it.Request.URL.Query {
			if q.Key != "" {
				query = append(query, q.Key)
			}
		}
		inv.Endpoints = append(inv.Endpoints, Endpoint{
			Method: strings.ToUpper(it.Request.Method), Path: path,
			Secured:  len(it.Request.Auth) > 0 && string(it.Request.Auth) != "null",
			IDParams: pathParams, QueryParams: query,
		})
	}
}

// postmanPath prefers the structured path array, else the path part of the
// raw URL, without scheme, host or query.
func postmanPath(segs json.RawMessage, raw string) string {
	var parts []string
	if json.Unmarshal(segs, &parts) == nil && len(parts) > 0 {
		return "/" + strings.Join(parts, "/")
	}
	u := raw
	if i := strings.Index(u, "://"); i >= 0 {
		u = u[i+3:]
		if k := strings.IndexByte(u, '/'); k >= 0 {
			u = u[k:]
		} else {
			u = "/"
		}
	}
	if k := strings.IndexAny(u, "?#"); k >= 0 {
		u = u[:k]
	}
	if u == "" {
		return "/"
	}
	return u
}
