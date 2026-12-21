// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package home

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 21, 20, 0, 0, 0, time.UTC)

func TestRegistryNewAndRefusedDevices(t *testing.T) {
	dir := t.TempDir()
	r, _ := OpenRegistry(dir)
	arp := "IP address       HW type     Flags       HW address            Mask     Device\n" +
		"192.168.1.1      0x1         0x2         aa:bb:cc:00:00:01     *        eth0\n" +
		"192.168.1.20     0x1         0x2         aa:bb:cc:00:00:20     *        eth0\n" +
		"192.168.1.30     0x1         0x0         00:00:00:00:00:00     *        eth0\n" +
		"8.8.8.8          0x1         0x2         aa:bb:cc:00:00:99     *        eth0\n"
	obs := ReadARP(strings.NewReader(arp), t0)
	if len(obs) != 2 {
		t.Fatalf("arp: %+v", obs)
	}
	ev := r.Observe(obs, t0)
	if len(ev) != 2 || ev[0].Kind != "nouvel-appareil" {
		t.Fatalf("first sight: %+v", ev)
	}
	at := func(l []Observation, d time.Duration) []Observation {
		out := append([]Observation(nil), l...)
		for i := range out {
			out[i].At = t0.Add(d)
		}
		return out
	}
	if ev := r.Observe(at(obs, time.Hour), t0.Add(time.Hour)); len(ev) != 0 {
		t.Fatalf("known devices raised events: %+v", ev)
	}
	if err := r.Set("aa:bb:cc:00:00:20", Refused, "", ""); err != nil {
		t.Fatal(err)
	}
	ev = r.Observe(at(obs[1:], 3*time.Hour), t0.Add(3*time.Hour))
	if len(ev) != 1 || ev[0].Kind != "appareil-refusé" {
		t.Fatalf("refused device back: %+v", ev)
	}
	// A device first seen by address alone keeps its history once its
	// MAC is known.
	r.Observe([]Observation{{IP: "192.168.1.50", Source: "dns"}}, t0)
	r.Observe([]Observation{{IP: "192.168.1.50", MAC: "aa:bb:cc:00:00:50", Source: "arp"}}, t0.Add(time.Minute))
	d, ok := r.ByIP("192.168.1.50")
	if !ok || d.Key != "aa:bb:cc:00:00:50" || !d.FirstSeen.Equal(t0) || len(d.Sources) != 2 {
		t.Fatalf("merge: %+v", d)
	}
	if err := r.Save(); err != nil {
		t.Fatal(err)
	}
	r2, err := OpenRegistry(dir)
	if err != nil || len(r2.List()) != 3 {
		t.Fatalf("reload: %v %d", err, len(r2.List()))
	}
}

func TestIncidentsCorrelateAndExplain(t *testing.T) {
	b, _ := OpenBook(t.TempDir())
	dev := "aa:bb:cc:00:00:20"
	// One blocked domain alone: an event, no incident.
	if in := b.Add([]Event{{At: t0, Kind: "domaine-bloqué", Device: dev, Detail: "evil.example bloqué", Severity: "low"}}, t0); len(in) != 0 {
		t.Fatalf("single weak signal made an incident: %+v", in)
	}
	// The same PC with its antivirus off: one critical incident.
	in := b.Add([]Event{{At: t0.Add(time.Hour), Kind: "pc-antivirus-coupé", Device: dev, Label: "PC salon", Detail: "Microsoft Defender désactivé", Severity: "high"}}, t0)
	if len(in) != 1 || in[0].Severity != "critical" || in[0].Rule != "pc-affaibli-et-contacts-malveillants" {
		t.Fatalf("correlation: %+v", in)
	}
	x := in[0].Explain
	if x.What == "" || x.Why == "" || x.AtRisk == "" || x.Risk == "" || len(x.Do) < 2 || !strings.Contains(x.What, "PC salon") || len(in[0].Timeline) != 2 {
		t.Fatalf("explanation: %+v", in[0])
	}
	// A new signal updates the same incident instead of opening another.
	b.Add([]Event{{At: t0.Add(2 * time.Hour), Kind: "domaine-bloqué", Device: dev, Detail: "bad.example bloqué", Severity: "low"}}, t0)
	all, _ := b.Snapshot(10)
	if len(all) != 1 || len(all[0].Timeline) != 3 {
		t.Fatalf("not grouped: %+v", all)
	}
	if err := b.Close(all[0].ID, "sam", t0); err != nil || b.Close(all[0].ID, "sam", t0) == nil {
		t.Fatalf("close: %v", err)
	}
}

func TestScore(t *testing.T) {
	if s, _ := Score(Facts{}); s != -1 {
		t.Fatalf("no scan: %d", s)
	}
	if s, why := Score(Facts{Watched: true, DNSFilter: true}); s != 10 || len(why) != 0 {
		t.Fatalf("clean: %d %v", s, why)
	}
	off := false
	s, why := Score(Facts{Watched: true, OpenIncidents: map[string]int{"critical": 1}, RiskyForwarding: 1, PCProtected: &off})
	if s != 2 || len(why) != 4 {
		t.Fatalf("bad home: %d %v", s, why)
	}
}

// fakeBox is a UPnP box with two forwardings.
func fakeBox(t *testing.T) (*httptest.Server, *[]string) {
	var deleted []string
	maps := []string{"3389|TCP|192.168.1.20|3389|rdp", "51413|UDP|192.168.1.21|51413|torrent"}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			fmt.Fprint(w, `<root><device><friendlyName>Box</friendlyName><deviceList><device><serviceList><service>
<serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType><controlURL>/ctl</controlURL></service></serviceList></device></deviceList></device></root>`)
			return
		}
		body, _ := io.ReadAll(r.Body)
		s := string(body)
		switch {
		case strings.Contains(r.Header.Get("SOAPAction"), "GetGenericPortMappingEntry"):
			var i int
			fmt.Sscanf(s[strings.Index(s, "<NewPortMappingIndex>")+len("<NewPortMappingIndex>"):], "%d", &i)
			if i >= len(maps) {
				w.WriteHeader(500)
				return
			}
			f := strings.Split(maps[i], "|")
			fmt.Fprintf(w, `<s:Envelope xmlns:s="x"><s:Body><u:GetGenericPortMappingEntryResponse><NewExternalPort>%s</NewExternalPort><NewProtocol>%s</NewProtocol><NewInternalClient>%s</NewInternalClient><NewInternalPort>%s</NewInternalPort><NewEnabled>1</NewEnabled><NewPortMappingDescription>%s</NewPortMappingDescription></u:GetGenericPortMappingEntryResponse></s:Body></s:Envelope>`, f[0], f[1], f[2], f[3], f[4])
		case strings.Contains(r.Header.Get("SOAPAction"), "DeletePortMapping"):
			deleted = append(deleted, s)
		}
	}))
	return srv, &deleted
}

func TestUPnPReadAndClose(t *testing.T) {
	srv, deleted := fakeBox(t)
	defer srv.Close()
	// httptest listens on 127.0.0.1, which is not a home address: refused.
	if _, err := Describe(context.Background(), srv.URL+"/desc.xml"); err == nil {
		t.Fatal("a loopback box was accepted")
	}
	g := &Gateway{Control: srv.URL + "/ctl", Service: "urn:schemas-upnp-org:service:WANIPConnection:1"}
	m, err := g.Mappings(context.Background())
	if err != nil || len(m) != 2 || m[0].Risky == "" || m[1].Risky != "" || m[0].Internal != "192.168.1.20" {
		t.Fatalf("%v %+v", err, m)
	}
	if err := g.Delete(context.Background(), 3389, "tcp"); err != nil || len(*deleted) != 1 || !strings.Contains((*deleted)[0], "<NewExternalPort>3389</NewExternalPort>") {
		t.Fatalf("delete: %v %v", err, *deleted)
	}
	if g.Delete(context.Background(), 0, "TCP") == nil || g.Delete(context.Background(), 80, "ICMP") == nil {
		t.Fatal("invalid forwarding accepted")
	}
}

func TestRegistryIPJoinsMAC(t *testing.T) {
	r, err := OpenRegistry(t.TempDir() + "/a.json")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	r.Observe([]Observation{{MAC: "3c:22:fb:00:00:20", IP: "192.168.1.20", Source: "arp", At: now}}, now)
	if ev := r.Observe([]Observation{{IP: "192.168.1.20", Source: "dns", At: now}}, now); len(ev) != 0 {
		t.Fatalf("an address held by a known device counted as new: %+v", ev)
	}
	if l := r.List(); len(l) != 1 || len(l[0].Sources) != 2 {
		t.Fatalf("%+v", l)
	}
}

func TestGuess(t *testing.T) {
	for _, c := range []struct {
		ip, mac, vendor string
		ports           []int
		gw              bool
		want            string
	}{
		{"172.20.10.1", "", "", nil, true, "box Internet ou routeur"},
		{"169.254.73.249", "", "CIMSYS Inc", nil, false, "adresse automatique"},
		{"192.168.1.40", "", "", []int{554}, false, "caméra"},
		{"192.168.1.30", "da:a1:19:00:00:01", "", nil, false, "téléphone ou ordinateur portable"},
		{"192.168.1.20", "", "", []int{445, 3389}, false, "ordinateur Windows"},
	} {
		if k, _ := Guess(c.ip, c.mac, c.vendor, "", "", c.ports, c.gw); k != c.want {
			t.Errorf("%s: %s, want %s", c.ip, k, c.want)
		}
	}
	if s := Explain(3389, "tcp", ""); s.Level != "high" || s.Risk == "" {
		t.Fatalf("%+v", s)
	}
}
