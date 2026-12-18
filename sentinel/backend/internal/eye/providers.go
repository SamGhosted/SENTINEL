// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package eye

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const maxBody = 8 << 20

func get(ctx context.Context, c *http.Client, url string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, errors.New("bad request")
	}
	req.Header.Set("User-Agent", "sentinel-eye")
	resp, err := c.Do(req)
	if err != nil {
		// Never return the URL: it may contain an API key.
		return nil, errors.New("request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxBody {
		return nil, errors.New("response too large")
	}
	return b, nil
}

// USGS reads the public USGS earthquake GeoJSON feed (no API key).
type USGS struct {
	Client *http.Client
	URL    string // default: magnitude 2.5+ of the past day
}

// Name implements Provider.
func (u *USGS) Name() string { return "usgs" }

// Fetch implements Provider.
func (u *USGS) Fetch(ctx context.Context, _ time.Time) ([]Event, error) {
	url := u.URL
	if url == "" {
		url = "https://earthquake.usgs.gov/earthquakes/feed/v1.0/summary/2.5_day.geojson"
	}
	b, err := get(ctx, u.Client, url)
	if err != nil {
		return nil, err
	}
	var fc struct {
		Features []struct {
			ID         string `json:"id"`
			Properties struct {
				Mag   *float64 `json:"mag"`
				Place string   `json:"place"`
				Time  int64    `json:"time"`
			} `json:"properties"`
			Geometry struct {
				Coordinates []float64 `json:"coordinates"`
			} `json:"geometry"`
		} `json:"features"`
	}
	if err := json.Unmarshal(b, &fc); err != nil {
		return nil, err
	}
	var out []Event
	for _, f := range fc.Features {
		if len(f.Geometry.Coordinates) < 2 || f.Properties.Mag == nil {
			continue
		}
		place := f.Properties.Place
		if len(place) > 200 {
			place = place[:200]
		}
		out = append(out, Event{
			ID: "usgs:" + f.ID, Kind: Earthquake, Origin: Official, Source: "USGS",
			ObservedAt: uint64(f.Properties.Time / 1000),
			Lat:        f.Geometry.Coordinates[1], Lon: f.Geometry.Coordinates[0],
			Summary: fmt.Sprintf("Séisme M%.1f – %s", *f.Properties.Mag, place),
		})
	}
	return out, nil
}

// FIRMS reads NASA FIRMS active fire detections (satellite estimates) for a
// bounding box. Requires a free MAP_KEY (NASA_FIRMS_MAP_KEY, never in Git);
// without it the provider reports itself disabled.
type FIRMS struct {
	Client *http.Client
	Key    string
	BBox   string // "west,south,east,north"
	Base   string // default https://firms.modaps.eosdis.nasa.gov
}

// Name implements Provider.
func (f *FIRMS) Name() string { return "firms" }

// Fetch implements Provider.
func (f *FIRMS) Fetch(ctx context.Context, _ time.Time) ([]Event, error) {
	if f.Key == "" {
		return nil, errors.New("disabled: NASA_FIRMS_MAP_KEY not set")
	}
	base := f.Base
	if base == "" {
		base = "https://firms.modaps.eosdis.nasa.gov"
	}
	b, err := get(ctx, f.Client, base+"/api/area/csv/"+f.Key+"/VIIRS_SNPP_NRT/"+f.BBox+"/1")
	if err != nil {
		return nil, err
	}
	r := csv.NewReader(strings.NewReader(string(b)))
	rows, err := r.ReadAll()
	if err != nil || len(rows) == 0 {
		return nil, errors.New("firms: bad csv")
	}
	col := map[string]int{}
	for i, h := range rows[0] {
		col[h] = i
	}
	for _, need := range []string{"latitude", "longitude", "acq_date", "acq_time"} {
		if _, ok := col[need]; !ok {
			return nil, errors.New("firms: missing column " + need)
		}
	}
	var out []Event
	for i, row := range rows[1:] {
		if i >= 5000 {
			break
		}
		lat, e1 := strconv.ParseFloat(row[col["latitude"]], 64)
		lon, e2 := strconv.ParseFloat(row[col["longitude"]], 64)
		hhmm := fmt.Sprintf("%04s", row[col["acq_time"]])
		t, e3 := time.Parse("2006-01-02 1504", row[col["acq_date"]]+" "+hhmm)
		if e1 != nil || e2 != nil || e3 != nil {
			continue
		}
		out = append(out, Event{
			ID: fmt.Sprintf("firms:%.4f:%.4f:%d", lat, lon, t.Unix()), Kind: Fire, Origin: Modelled,
			Source: "NASA FIRMS", ObservedAt: uint64(t.Unix()), Lat: lat, Lon: lon,
			Summary: "Foyer de chaleur détecté par satellite (estimation)",
		})
	}
	return out, nil
}

// GDACS reads the Global Disaster Alert and Coordination System (United
// Nations and European Commission) event list: earthquakes, tropical
// cyclones, floods, volcanoes, droughts and wildfires worldwide, public
// and without any key. GDACS alerts are impact estimates computed from
// models, hence "Modelled". Attribution: "GDACS" (source of every event).
type GDACS struct {
	Client *http.Client
	Base   string // default https://www.gdacs.org
	// Types to read (GDACS codes); default every type.
	Types []string
}

// Name implements Provider.
func (g *GDACS) Name() string { return "gdacs" }

var gdacsKinds = map[string]string{"EQ": Earthquake, "TC": Storm, "FL": Flood, "WF": Fire, "VO": Other, "DR": Other}

var gdacsLabel = map[string]string{"EQ": "Séisme", "TC": "Cyclone tropical", "FL": "Inondation", "WF": "Feu de forêt", "VO": "Éruption volcanique", "DR": "Sécheresse"}

var gdacsLevel = map[string]string{"Green": "alerte verte", "Orange": "alerte orange", "Red": "alerte rouge"}

// Fetch implements Provider. One request per event type (the API needs
// one); a type that fails fails the whole fetch, so that the previous
// complete answer is kept rather than a partial one.
func (g *GDACS) Fetch(ctx context.Context, _ time.Time) ([]Event, error) {
	base := g.Base
	if base == "" {
		base = "https://www.gdacs.org"
	}
	types := g.Types
	if len(types) == 0 {
		types = []string{"EQ", "TC", "FL", "VO", "DR", "WF"}
	}
	var out []Event
	for _, t := range types {
		kind, ok := gdacsKinds[t]
		if !ok {
			return nil, fmt.Errorf("gdacs: unknown type %q", t)
		}
		b, err := get(ctx, g.Client, base+"/gdacsapi/api/events/geteventlist/MAP?eventtype="+t)
		if err != nil {
			return nil, err
		}
		var fc struct {
			Features []struct {
				Properties struct {
					EventType  string `json:"eventtype"`
					EventID    int64  `json:"eventid"`
					EpisodeID  int64  `json:"episodeid"`
					Name       string `json:"name"`
					AlertLevel string `json:"alertlevel"`
					ToDate     string `json:"todate"`
					Class      string `json:"Class"`
				} `json:"properties"`
				Geometry struct {
					Type string `json:"type"`
					// Polygons nest arrays: decoded only for points.
					Coordinates json.RawMessage `json:"coordinates"`
				} `json:"geometry"`
			} `json:"features"`
		}
		if err := json.Unmarshal(b, &fc); err != nil {
			return nil, errors.New("gdacs: bad json")
		}
		for i, f := range fc.Features {
			if i >= 2000 {
				break
			}
			p := f.Properties
			var xy []float64
			if f.Geometry.Type != "Point" || json.Unmarshal(f.Geometry.Coordinates, &xy) != nil || len(xy) < 2 || p.EventType != t {
				continue
			}
			at, err := time.Parse("2006-01-02T15:04:05", p.ToDate)
			if err != nil {
				continue
			}
			name := p.Name
			if len(name) > 160 {
				name = name[:160]
			}
			summary := gdacsLabel[t] + " – " + name
			if l, ok := gdacsLevel[p.AlertLevel]; ok {
				summary += " (" + l + " GDACS)"
			}
			out = append(out, Event{
				ID: fmt.Sprintf("gdacs:%s:%d:%d", t, p.EventID, p.EpisodeID), Kind: kind, Origin: Modelled, Source: "GDACS",
				ObservedAt: uint64(at.Unix()), Lat: xy[1], Lon: xy[0],
				Summary: summary,
			})
		}
	}
	return out, nil
}

// Simulated produces clearly labelled fake events around a point, for
// demonstrations without any API key. Never marked official.
type Simulated struct {
	Lat, Lon float64
}

// Name implements Provider.
func (s *Simulated) Name() string { return "simulated" }

// Fetch implements Provider.
func (s *Simulated) Fetch(_ context.Context, now time.Time) ([]Event, error) {
	t := uint64(now.Unix())
	return []Event{
		{ID: "sim:1", Kind: Flood, Origin: Modelled, Source: "simulation", ObservedAt: t - 600, Lat: s.Lat + 0.01, Lon: s.Lon, Summary: "[SIMULATION] Crue"},
		{ID: "sim:2", Kind: RoadClosure, Origin: Unverified, Source: "simulation", ObservedAt: t - 1200, Lat: s.Lat, Lon: s.Lon + 0.01, Summary: "[SIMULATION] Route coupée"},
		{ID: "sim:3", Kind: ShelterOpen, Origin: Modelled, Source: "simulation", ObservedAt: t - 3600, Lat: s.Lat - 0.01, Lon: s.Lon, Summary: "[SIMULATION] Abri ouvert"},
	}, nil
}
