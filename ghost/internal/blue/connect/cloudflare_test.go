// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package connect

import (
	"encoding/json"
	"testing"
	"time"
)

func TestAdaptCloudflare(t *testing.T) {
	lines := []string{
		`{"ClientIP":"203.0.113.9","ClientRequestHost":"shop.example","ClientRequestMethod":"GET","ClientRequestURI":"/item?id=1%27%20OR%20%271%27=%271","ClientRequestUserAgent":"curl/8","EdgeResponseStatus":403,"EdgeStartTimestamp":"2026-11-22T14:03:01Z","SecurityAction":"block","RayID":"8a1b2c3d4e5f6a7b"}`,
		`{"ClientIP":"2001:db8::7","ClientRequestHost":"Shop.Example","ClientRequestMethod":"POST","ClientRequestURI":"/wp-login.php","EdgeResponseStatus":200,"EdgeStartTimestamp":1795183381000000000}`,
		`{"ClientIP":"198.51.100.2","ClientRequestHost":"shop.example","ClientRequestMethod":"GET","ClientRequestURI":"/","EdgeResponseStatus":200,"EdgeStartTimestamp":1795183381}`,
	}
	want := []struct{ class, action, outcome, host string }{
		{WebClassInjection, "block", "failure", "shop.example"},
		{WebClassAdminLogin, "", "success", "shop.example"},
		{"", "", "success", "shop.example"},
	}
	for i, l := range lines {
		out, ok := adaptCloudflare([]byte(l), Context{Now: time.Now()})
		if !ok {
			t.Fatalf("line %d not read", i)
		}
		var e v1
		_ = json.Unmarshal(out, &e)
		w := want[i]
		if e.Attrs["web_class"] != w.class || e.Attrs["edge_action"] != w.action || e.Outcome != w.outcome || e.Host != w.host || e.Action != "http.request" {
			t.Errorf("line %d: %+v", i, e)
		}
	}
	if out, _ := adaptCloudflare([]byte(lines[0]), Context{Host: "a-dom.example"}); !json.Valid(out) {
		t.Fatal("configured host")
	}
	for _, bad := range []string{`{}`, `{"ClientIP":"x","ClientRequestMethod":"GET","ClientRequestURI":"/","EdgeResponseStatus":200,"EdgeStartTimestamp":1}`, `not json`} {
		if _, ok := adaptCloudflare([]byte(bad), Context{Host: "h"}); ok {
			t.Errorf("read: %s", bad)
		}
	}
}
