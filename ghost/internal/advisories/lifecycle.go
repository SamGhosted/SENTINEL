// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package advisories

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Cycle is one release cycle of a product (endoflife.date format).
type Cycle struct {
	Cycle   string `json:"cycle"`
	EOL     string `json:"eol"`               // date YYYY-MM-DD, "" when not announced
	Support string `json:"support,omitempty"` // end of active support
	Latest  string `json:"latest,omitempty"`
	LTS     bool   `json:"lts,omitempty"`
}

// Lifecycles are cycles by product.
type Lifecycles map[string][]Cycle

// Builtin is a small table for the systems GHOST meets most, dated: newer
// data comes from the endoflife.date files (LoadLifecycles), which win.
// Source: vendors' published lifecycles, as of 2026-11.
var Builtin = Lifecycles{
	"windows": {
		{Cycle: "10", EOL: "2025-10-14", Latest: "22H2"}, {Cycle: "11-23h2", EOL: "2025-11-11"}, {Cycle: "11-24h2", EOL: "2026-10-13"}, {Cycle: "11-25h2", EOL: "2027-10-12"},
	},
	"windows-server": {
		{Cycle: "2012", EOL: "2023-10-10"}, {Cycle: "2012-r2", EOL: "2023-10-10"}, {Cycle: "2016", EOL: "2027-01-12"}, {Cycle: "2019", EOL: "2029-01-09"},
		{Cycle: "2022", EOL: "2031-10-14"}, {Cycle: "2025", EOL: "2034-11-14"},
	},
	"debian": {
		{Cycle: "9", EOL: "2022-06-30"}, {Cycle: "10", EOL: "2024-06-30"}, {Cycle: "11", EOL: "2026-08-31"}, {Cycle: "12", EOL: "2028-06-30"}, {Cycle: "13", EOL: "2030-06-30"},
	},
	"ubuntu": {
		{Cycle: "16.04", EOL: "2021-04-30", LTS: true}, {Cycle: "18.04", EOL: "2023-05-31", LTS: true}, {Cycle: "20.04", EOL: "2025-05-31", LTS: true},
		{Cycle: "22.04", EOL: "2027-06-30", LTS: true}, {Cycle: "24.04", EOL: "2029-05-31", LTS: true}, {Cycle: "25.04", EOL: "2026-01-31"}, {Cycle: "25.10", EOL: "2026-07-31"},
	},
	"rhel":      {{Cycle: "7", EOL: "2024-06-30"}, {Cycle: "8", EOL: "2029-05-31"}, {Cycle: "9", EOL: "2032-05-31"}, {Cycle: "10", EOL: "2035-05-31"}},
	"centos":    {{Cycle: "7", EOL: "2024-06-30"}, {Cycle: "8", EOL: "2021-12-31"}},
	"php":       {{Cycle: "7.4", EOL: "2022-11-28"}, {Cycle: "8.0", EOL: "2023-11-26"}, {Cycle: "8.1", EOL: "2025-12-31"}, {Cycle: "8.2", EOL: "2026-12-31"}, {Cycle: "8.3", EOL: "2027-12-31"}, {Cycle: "8.4", EOL: "2028-12-31"}},
	"wordpress": {{Cycle: "6.6", EOL: "2025-04-15"}, {Cycle: "6.7", EOL: "2025-12-02"}, {Cycle: "6.8", EOL: ""}},
	"drupal":    {{Cycle: "7", EOL: "2025-01-05"}, {Cycle: "9", EOL: "2023-11-01"}, {Cycle: "10", EOL: "2026-12-09"}, {Cycle: "11", EOL: ""}},
	"tomcat":    {{Cycle: "8.5", EOL: "2024-03-31"}, {Cycle: "9", EOL: ""}, {Cycle: "10.1", EOL: ""}},
}

// LoadLifecycles reads endoflife.date product files (<product>.json, a
// list of cycles) from a directory, over the built-in table.
func LoadLifecycles(dir string) (Lifecycles, error) {
	out := Lifecycles{}
	for k, v := range Builtin {
		out[k] = v
	}
	if dir == "" {
		return out, nil
	}
	files, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil {
		return nil, err
	}
	for _, f := range files {
		b, err := os.ReadFile(f) // #nosec G304 -- files of the operator's lifecycle directory
		if err != nil {
			return nil, err
		}
		var raw []map[string]any
		if err := json.Unmarshal(b, &raw); err != nil {
			return nil, errors.New("advisories: " + filepath.Base(f) + ": not an endoflife.date product file")
		}
		var cs []Cycle
		for _, r := range raw {
			c := Cycle{Cycle: str(r["cycle"]), Latest: str(r["latest"]), Support: str(r["support"])}
			switch e := r["eol"].(type) {
			case string:
				c.EOL = e
			case bool:
				if e {
					c.EOL = "1970-01-01" // ended, date unknown
				}
			}
			if l, ok := r["lts"].(bool); ok {
				c.LTS = l
			}
			if c.Cycle != "" {
				cs = append(cs, c)
			}
		}
		out[strings.TrimSuffix(filepath.Base(f), ".json")] = cs
	}
	return out, nil
}

func str(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case float64:
		b, _ := json.Marshal(x)
		return string(b)
	}
	return ""
}

// Support states.
const (
	Supported   = "supporté"
	EndingSoon  = "fin de support proche"
	EndOfLife   = "hors support"
	UnknownLife = "inconnu"
)

// LifeStatus is the support state of a product version.
type LifeStatus struct {
	Product, Version, Cycle, EOL, State, Target string
}

// Status finds the cycle of a version (the longest cycle that prefixes
// it) and its support state; Target is the newest supported cycle.
func (l Lifecycles) Status(product, version string, now time.Time, soon time.Duration) LifeStatus {
	st := LifeStatus{Product: product, Version: version, State: UnknownLife}
	cs := l[product]
	best := ""
	var cur Cycle
	for _, c := range cs {
		cv := strings.ToLower(c.Cycle)
		v := strings.ToLower(version)
		if v == cv || strings.HasPrefix(v, cv+".") || strings.HasPrefix(v, cv+"-") || strings.HasPrefix(v, cv+" ") {
			if len(cv) > len(best) {
				best, cur = cv, c
			}
		}
	}
	// newest supported cycle, for the target
	sorted := append([]Cycle(nil), cs...)
	sort.Slice(sorted, func(i, j int) bool { return CompareVersions(sorted[i].Cycle, sorted[j].Cycle) > 0 })
	for _, c := range sorted {
		if c.EOL == "" || c.EOL > now.Format("2006-01-02") {
			st.Target = c.Cycle
			if c.Latest != "" {
				st.Target = c.Latest
			}
			break
		}
	}
	if best == "" {
		return st
	}
	st.Cycle, st.EOL = cur.Cycle, cur.EOL
	switch {
	case cur.EOL == "":
		st.State = Supported
	case cur.EOL <= now.Format("2006-01-02"):
		st.State = EndOfLife
	case cur.EOL <= now.Add(soon).Format("2006-01-02"):
		st.State = EndingSoon
	default:
		st.State = Supported
	}
	return st
}
