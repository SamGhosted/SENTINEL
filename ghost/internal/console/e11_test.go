// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package console

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/notify"
	"github.com/SamGhosted/SENTINEL/ghost/internal/cabinet"
)

// E11: the management view, the trends, the four PDF reports (sealed),
// the monthly report once a month.
func TestDirectionTrendsAndPDF(t *testing.T) {
	ws, h, users := setup(t)
	admin := login(t, h, "sam", users["sam"])
	raw, err := os.ReadFile("../confaudit/testdata/windows.json")
	if err != nil {
		t.Fatal(err)
	}
	if w := admin.do("POST", "/api/upload?kind=export", raw); w.Code != 200 {
		t.Fatal(w.Body)
	}
	// History: an older snapshot with a worse score, then today.
	st, _ := ws.Trends()
	old, _ := ws.TakeSnapshot(time.Now().AddDate(0, -3, 0))
	old.Global, old.At = 16, time.Now().AddDate(0, -3, 0)
	old.Findings["gone"] = old.Findings[firstKey(old.Findings)]
	if err := st.Record(old); err != nil {
		t.Fatal(err)
	}
	w := admin.do("GET", "/api/direction", nil)
	var d Direction
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &d) != nil {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if len(d.Evolution.Labels) != 12 || d.Evolution.Points[8] == nil || *d.Evolution.Points[8] != 16 || len(d.TopRisks) == 0 || len(d.TopRisks) > 5 || d.TopRisks[0].Plain == "" {
		t.Fatalf("%+v", d)
	}
	from := time.Now().AddDate(0, -3, 0).Format("2006-01-02")
	if w := admin.do("GET", "/api/trends?from="+from+"&to="+time.Now().Format("2006-01-02"), nil); w.Code != 200 || !strings.Contains(w.Body.String(), `"fixed":[{"id":"gone"`) {
		t.Fatalf("%s", w.Body)
	}
	for _, kind := range []string{PDFDirection, PDFAudit, PDFNIS2, PDFGovernance} {
		w := admin.do("POST", "/api/report/pdf", map[string]string{"Kind": kind})
		var res struct{ Name string }
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &res) != nil || !strings.HasSuffix(res.Name, ".pdf") {
			t.Fatalf("%s: %d %s", kind, w.Code, w.Body.String())
		}
		g := admin.do("GET", "/api/report/pdf/"+res.Name, nil)
		if g.Code != 200 || !bytes.HasPrefix(g.Body.Bytes(), []byte("%PDF-1.4")) {
			t.Fatalf("%s: %d", kind, g.Code)
		}
		sealRaw, err := os.ReadFile(ws.path("reports", res.Name+".seal.json"))
		if err != nil {
			t.Fatal("no seal")
		}
		if _, err := cabinet.Verify(g.Body.Bytes(), sealRaw, ws.key.Public().(ed25519.PublicKey)); err != nil {
			t.Fatalf("%s: seal does not verify: %v", kind, err)
		}
		time.Sleep(1100 * time.Millisecond) // names are per second
	}
	if w := admin.do("POST", "/api/report/pdf", map[string]string{"Kind": "../x"}); w.Code == 200 {
		t.Fatal("unknown kind accepted")
	}
	if w := admin.do("GET", "/api/report/pdf/..%2Fledger", nil); w.Code == 200 {
		t.Fatal("path traversal")
	}
	// The monthly report, once.
	sim := &notify.Simulated{}
	ch := map[string]notify.Channel{"simulated": sim}
	name, err := ws.MonthlyReport(context.Background(), ch, time.Now())
	if err != nil || name == "" || len(sim.Messages()) != 1 || !strings.Contains(sim.Messages()[0].Title, "rapport mensuel") {
		t.Fatalf("%q %v %+v", name, err, sim.Messages())
	}
	if again, _ := ws.MonthlyReport(context.Background(), ch, time.Now()); again != "" || len(sim.Messages()) != 1 {
		t.Fatal("monthly report twice")
	}
}

func firstKey[V any](m map[string]V) string {
	for k := range m {
		return k
	}
	return ""
}
