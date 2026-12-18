// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package eye

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

var now = time.Unix(1_800_000_000, 0)

const usgsFeed = `{"type":"FeatureCollection","features":[
{"id":"us1","properties":{"mag":4.2,"place":"10 km N of X","time":1799996400000},"geometry":{"coordinates":[2.35,48.85,10]}},
{"id":"us2","properties":{"mag":null,"place":"?","time":1799996400000},"geometry":{"coordinates":[2.35,48.85,10]}},
{"id":"us3","properties":{"mag":5.0,"place":"far","time":1799996400000},"geometry":{"coordinates":[139.7,35.7,10]}}]}`

const firmsCSV = "latitude,longitude,bright_ti4,acq_date,acq_time,confidence\n48.86,2.36,330,2027-01-15,945,n\nbad,row,1,2,3,4\n"

func TestProvidersAndAggregator(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/api/area/csv/") {
			_, _ = w.Write([]byte(firmsCSV))
			return
		}
		_, _ = w.Write([]byte(usgsFeed))
	}))
	defer srv.Close()
	firmsTime := time.Date(2027, 1, 15, 9, 45, 0, 0, time.UTC)
	a := &Aggregator{
		MaxAge: 365 * 24 * time.Hour,
		Providers: []Provider{
			&USGS{Client: srv.Client(), URL: srv.URL},
			&FIRMS{Client: srv.Client(), Key: "test-key", BBox: "-5,41,10,51", Base: srv.URL},
			&FIRMS{Client: srv.Client()}, // no key: disabled, does not break the rest
			&Simulated{Lat: 48.85, Lon: 2.35},
		},
	}
	a.Refresh(context.Background(), firmsTime.Add(time.Hour))
	evs, err := a.Near(48.85, 2.35, 20)
	if err != nil {
		t.Fatal(err)
	}
	var quake, fire, sims int
	for _, e := range evs {
		switch {
		case e.Kind == Earthquake && e.Origin == Official:
			quake++
		case e.Kind == Fire && e.Origin == Modelled:
			fire++
		case e.Source == "simulation":
			sims++
			if e.Origin == Official || !strings.HasPrefix(e.Summary, "[SIMULATION]") {
				t.Fatal("simulated event not clearly labelled")
			}
		}
	}
	if quake != 1 || fire != 1 || sims != 3 {
		t.Fatalf("quake %d fire %d sims %d: %+v", quake, fire, sims, evs)
	}
	if _, ok := a.Status()["firms"]; !ok {
		t.Fatal("disabled provider not reported")
	}
	if _, err := a.Near(0, 0, 5000); err == nil {
		t.Fatal("unbounded radius accepted")
	}
}

func TestMergeCorroboratesWithoutPromoting(t *testing.T) {
	ev := []Event{
		{ID: "a", Kind: Flood, Origin: Unverified, Source: "s1", ObservedAt: 100, Lat: 48.85, Lon: 2.35},
		{ID: "b", Kind: Flood, Origin: Unverified, Source: "s2", ObservedAt: 200, Lat: 48.851, Lon: 2.351},
		{ID: "c", Kind: Flood, Origin: Unverified, Source: "s2", ObservedAt: 300, Lat: 48.852, Lon: 2.35},
		{ID: "d", Kind: Fire, Origin: Unverified, Source: "s1", ObservedAt: 100, Lat: 48.85, Lon: 2.35},
	}
	m := Merge(ev)
	if len(m) != 2 {
		t.Fatalf("%+v", m)
	}
	for _, e := range m {
		if e.Kind == Flood && (e.Corroborations != 2 || e.Origin != Unverified || e.ObservedAt != 300) {
			t.Fatalf("flood cluster %+v", e)
		}
	}
}

func TestClosedKinds(t *testing.T) {
	e := Event{ID: "x", Kind: "Person", Origin: Official, Source: "s", Lat: 1, Lon: 1}
	if e.Valid() {
		t.Fatal("person kind accepted")
	}
}

func TestErrorsNeverLeakTheKey(t *testing.T) {
	f := &FIRMS{Client: &http.Client{Timeout: time.Second}, Key: "SECRET-KEY-123", BBox: "0,0,1,1", Base: "http://127.0.0.1:1"}
	_, err := f.Fetch(context.Background(), now)
	if err == nil || strings.Contains(err.Error(), "SECRET-KEY-123") {
		t.Fatalf("error leaks key: %v", err)
	}
}

const gdacsEQ = `{"type":"FeatureCollection","features":[
{"type":"Feature","geometry":{"type":"Point","coordinates":[2.36,48.86]},"properties":{"eventtype":"EQ","eventid":1,"episodeid":2,"name":"Earthquake near X","alertlevel":"Orange","todate":"2027-01-15T09:00:00","Class":"Point_Centroid"}},
{"type":"Feature","geometry":{"type":"Polygon","coordinates":[[[1,2],[3,4]]]},"properties":{"eventtype":"EQ","eventid":1,"episodeid":2,"name":"shape","alertlevel":"Orange","todate":"2027-01-15T09:00:00","Class":"Poly_Intensity"}},
{"type":"Feature","geometry":{"type":"Point","coordinates":[2.36,48.86]},"properties":{"eventtype":"EQ","eventid":3,"episodeid":4,"name":"bad date","todate":"yesterday"}}]}`

// AUD-07: GDACS needs no key; a failing source keeps serving its last good
// events and is reported as stale; states never hold a URL or a key.
func TestGDACSAndSourceStates(t *testing.T) {
	fail := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if fail {
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		if r.URL.Query().Get("eventtype") != "EQ" {
			t.Errorf("query: %s", r.URL.RawQuery)
		}
		_, _ = w.Write([]byte(gdacsEQ))
	}))
	defer srv.Close()
	at := time.Date(2027, 1, 15, 10, 0, 0, 0, time.UTC)
	a := &Aggregator{MaxAge: 48 * time.Hour, Providers: []Provider{
		&GDACS{Client: srv.Client(), Base: srv.URL, Types: []string{"EQ"}},
		&FIRMS{Client: srv.Client()}, // no key
	}}
	if !a.HasRealSource() {
		t.Fatal("GDACS is a real source")
	}
	a.Refresh(context.Background(), at)
	evs, _ := a.Near(48.85, 2.35, 20)
	if len(evs) != 1 || evs[0].Source != "GDACS" || evs[0].Origin != Modelled || !strings.Contains(evs[0].Summary, "alerte orange") {
		t.Fatalf("events: %+v", evs)
	}
	st := a.Sources()
	if st[0].State != StateActive || st[0].Events != 1 || st[1].State != StateDisabled {
		t.Fatalf("states: %+v", st)
	}
	fail = true
	a.Refresh(context.Background(), at.Add(10*time.Minute))
	if evs, _ := a.Near(48.85, 2.35, 20); len(evs) != 1 {
		t.Fatalf("last good events lost on failure: %+v", evs)
	}
	st = a.Sources()
	if st[0].State != StateStale || st[0].LastOK != at.Unix() || strings.Contains(st[0].Detail, srv.URL) {
		t.Fatalf("stale state: %+v", st[0])
	}
	if !(&Aggregator{Providers: []Provider{&Simulated{}}}).Sources()[0].Simulate {
		t.Fatal("simulation not flagged")
	}
}

// The PWA's globe asks for radius_km=2500: a smaller server bound left the
// live view empty, with a misleading "server unreachable" message.
func TestPWARadiusWithinServerBound(t *testing.T) {
	src, err := os.ReadFile("../../../pwa/eye.js")
	if err != nil {
		t.Skip("PWA not next to the backend:", err)
	}
	m := regexp.MustCompile(`radius_km=(\d+)`).FindAllSubmatch(src, -1)
	if len(m) == 0 {
		t.Fatal("no radius_km in pwa/eye.js")
	}
	for _, x := range m {
		r, _ := strconv.Atoi(string(x[1]))
		if r <= 0 || r > MaxRadiusKm {
			t.Errorf("pwa/eye.js asks radius_km=%d, server accepts up to %d", r, MaxRadiusKm)
		}
		a := &Aggregator{}
		if _, err := a.Near(20, 0, float64(r)); err != nil {
			t.Errorf("Near(%d km): %v", r, err)
		}
	}
}
