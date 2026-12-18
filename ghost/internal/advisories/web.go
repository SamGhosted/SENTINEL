// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package advisories

import (
	"encoding/json"
	"errors"
	"fmt"

	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/webcheck"
	"github.com/SamGhosted/SENTINEL/ghost/internal/vuln"
	"github.com/SamGhosted/SENTINEL/ghost/internal/webtech"
)

// WebSite is the technologies identified on one site by the webcheck
// review (L3, under the decision point and approval).
type WebSite struct {
	Site string         `json:"site"`
	Tech []webtech.Tech `json:"tech"`
}

// FromWebcheck reads the technologies of a webcheck evidence file.
func FromWebcheck(raw []byte) ([]WebSite, error) {
	var r webcheck.Report
	if err := json.Unmarshal(raw, &r); err != nil || r.Format != webcheck.ReportFormat {
		return nil, errors.New("advisories: not a webcheck report")
	}
	var out []WebSite
	for _, a := range r.Addresses {
		var lists [][]webtech.Tech
		for _, p := range a.Pages {
			lists = append(lists, p.Tech)
		}
		if ts := webtech.Merge(lists...); len(ts) > 0 {
			host := r.Host
			if host == "" {
				host = a.Address
			}
			out = append(out, WebSite{Site: fmt.Sprintf("%s://%s:%d", r.Scheme, host, a.Port), Tech: ts})
		}
	}
	return out, nil
}

// WebDevices turns the versioned technologies into devices (for the
// lifecycle and advisory matching) and components (for the CVE data set
// of the vuln engine).
func WebDevices(sites []WebSite) ([]Device, []vuln.Component) {
	var ds []Device
	var cs []vuln.Component
	for _, s := range sites {
		for _, t := range s.Tech {
			if t.Version == "" {
				continue
			}
			ds = append(ds, Device{Host: s.Site, Product: t.Name, Version: t.Version, Source: "webtech:" + t.Evidence})
			if p, v, ok := vuln.Normalize(t.Name, t.Version); ok {
				cs = append(cs, vuln.Component{Target: s.Site, Product: p, Version: v, Source: "webtech"})
			}
		}
	}
	return ds, cs
}
