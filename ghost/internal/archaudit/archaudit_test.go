// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package archaudit

import (
	"encoding/xml"
	"strings"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/netmap"
)

// The lab: msf2, lnx and web in one network without filtering.
func labMap() netmap.Map {
	svc := func(ports ...int) []netmap.Service {
		var out []netmap.Service
		for _, p := range ports {
			out = append(out, netmap.Service{Port: p})
		}
		return out
	}
	return netmap.Map{Range: "10.66.0.0/24", Devices: []netmap.Device{
		{Address: "10.66.0.10", Services: svc(21, 22, 23, 80, 3306, 5432)}, // msf2
		{Address: "10.66.0.20", Services: svc(22)},                         // lnx
		{Address: "10.66.0.30", Services: svc(80, 443)},                    // web
	}}
}

func ids(gs []Gap) string {
	var out []string
	for _, g := range gs {
		out = append(out, g.ID)
	}
	return strings.Join(out, ",")
}

// E22 end criterion: one zone without filtering, and a precise
// segmentation is recommended.
func TestLabIsFlat(t *testing.T) {
	m := FromMap(Model{Org: "Labo"}, labMap())
	if err := m.Check(); err != nil {
		t.Fatal(err)
	}
	if len(m.Zones) != 1 || m.Zones[0].Kind != ZoneFlat || len(m.Assets) != 3 || m.Assets[0].Kind != "database" {
		t.Fatalf("%+v", m)
	}
	r := Audit(m)
	if !strings.Contains(ids(r.Gaps), "ARCH-FLAT-reseau") {
		t.Fatalf("%s", ids(r.Gaps))
	}
	rep := Report(m, r, time.Now())
	if !strings.Contains(rep, "Séparer au moins une zone serveurs, une zone postes et une zone d'administration") || !strings.Contains(rep, "ISO/IEC 27001 A.8.22") {
		t.Fatal(rep)
	}
	svg := SVG(m, r.Gaps)
	if !strings.HasPrefix(svg, "<svg") || xml.Unmarshal([]byte(svg), new(struct{})) != nil {
		t.Fatal("invalid SVG")
	}
}

func TestChecks(t *testing.T) {
	yes := true
	m := Model{Format: Format, Org: "Acme",
		Zones: []Zone{{ID: "inet", Name: "Internet", Kind: ZoneInternet}, {ID: "srv", Name: "Serveurs", Kind: ZoneServers, Networks: []string{"10.0.1.0/24"}},
			{ID: "ws", Name: "Postes", Kind: ZoneWorkstations, Networks: []string{"10.0.2.0/24"}}, {ID: "adm", Name: "Admin", Kind: ZoneAdmin}},
		Assets: []Asset{{ID: "fw", Name: "fw-1", Zone: "srv", Kind: "firewall", Functions: []string{"firewall"}},
			{ID: "db", Name: "sql-1", Zone: "srv", Kind: "database", Critical: true, Addresses: []string{"10.0.1.5"}},
			{ID: "dc", Name: "dc-1", Zone: "srv", Kind: "domain-controller"}},
		Links: []Link{{A: "inet", B: "srv", Via: "fw", Filtering: true}, {A: "srv", B: "ws", Filtering: true}, {A: "adm", B: "ws"}},
		Flows: []Flow{{From: "ws", To: "db", Port: 1433, Justified: true, Source: "config"}, {From: "inet", To: "srv", Port: 3389, Justified: true, Source: "config"},
			{From: "ws", To: "srv", Port: 443, Justified: true, Encrypted: &yes, Source: "config"}}}
	if err := m.Check(); err != nil {
		t.Fatal(err)
	}
	m.AddObserved([]Observed{{Src: "10.0.2.9", Dst: "10.0.1.5", Port: 21}})
	r := Audit(m)
	got := ids(r.Gaps)
	for _, want := range []string{"ARCH-WS-DB-ws-db-1433", "ARCH-ADMIN-EXPOSED-srv-3389", "ARCH-ADMIN-OPEN-ws", "ARCH-SPOF-FW", "ARCH-SPOF-DC",
		"ARCH-BACKUP-NONE", "ARCH-LOG-srv", "ARCH-DEPTH-db", "ARCH-UNJUST-ws-db-21", "ARCH-CLEAR-ws-db-21"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %s in %s", want, got)
		}
	}
	if strings.Contains(got, "ARCH-UNJUST-ws-srv-443") || strings.Contains(got, "ARCH-CLEAR-ws-srv-443") {
		t.Fatal("a justified, encrypted flow raised a gap")
	}
	if r.Depth[0].Barriers != 1 || r.CIA.A == 0 {
		t.Fatalf("%+v", r)
	}
	for name, bad := range map[string]Model{
		"format": {Zones: m.Zones},
		"kind":   {Format: Format, Zones: []Zone{{ID: "x", Kind: "moon"}}},
		"zone":   {Format: Format, Zones: m.Zones, Assets: []Asset{{ID: "a", Zone: "nope"}}},
		"link":   {Format: Format, Zones: m.Zones, Links: []Link{{A: "inet", B: "inet"}}},
	} {
		if bad.Check() == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestDrawIO(t *testing.T) {
	raw := `<mxfile><diagram name="p1"><mxGraphModel><root><mxCell id="0"/><mxCell id="1" parent="0"/>
<mxCell id="z1" value="DMZ" style="swimlane" vertex="1" parent="1"/>
<mxCell id="z2" value="Postes &lt;b&gt;utilisateurs&lt;/b&gt;" style="swimlane" vertex="1" parent="1"/>
<mxCell id="s1" value="Serveur web" style="rounded=1" vertex="1" parent="z1"/>
<mxCell id="p1" value="PC compta" vertex="1" parent="z2"/>
<mxCell id="e1" edge="1" source="z1" target="z2" parent="1"/>
</root></mxGraphModel></diagram></mxfile>`
	m, err := DrawIO([]byte(raw), "Acme")
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Zones) != 2 || m.Zones[0].Kind != ZoneDMZ || m.Zones[1].Kind != ZoneWorkstations || m.Zones[1].Name != "Postes utilisateurs" ||
		len(m.Assets) != 2 || m.Assets[0].Kind != "server" || m.Assets[1].Kind != "workstation" || len(m.Links) != 1 || m.Links[0].Filtering {
		t.Fatalf("%+v", m)
	}
	if _, err := DrawIO([]byte(`<mxfile><diagram>7ZVNb9swDIb/jI8F/JG0O9Zp1x02YEAOOw+KxNhCZVGT6Sbpr</diagram></mxfile>`), "x"); err == nil {
		t.Fatal("compressed diagram accepted")
	}
}
