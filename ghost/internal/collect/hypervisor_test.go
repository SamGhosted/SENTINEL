// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package collect

import (
	"context"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/SamGhosted/SENTINEL/ghost/internal/inventory"
	"github.com/SamGhosted/SENTINEL/ghost/internal/vault"
)

func tlsServer(t *testing.T, h http.HandlerFunc) (host string, port int, ca []byte) {
	s := httptest.NewTLSServer(h)
	t.Cleanup(s.Close)
	ca = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw})
	h0, p, _ := net.SplitHostPort(s.Listener.Addr().String())
	port, _ = strconv.Atoi(p)
	return h0, port, ca
}

func TestProxmoxInventory(t *testing.T) {
	host, port, ca := tlsServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.Header.Get("Authorization") != "PVEAPIToken=audit@pve!ghost=s3cr3t" {
			w.WriteHeader(401)
			return
		}
		_, _ = w.Write([]byte(`{"data":[{"type":"node","node":"pve1"},{"type":"qemu","node":"pve1","vmid":101,"name":"web"},{"type":"storage","node":"pve1"}]}`))
	})
	inv := inventory.New()
	obs, err := HypervisorCollector{Platform: "proxmox", Port: port, CACert: ca, Cred: vault.Secret{Token: "audit@pve!ghost=s3cr3t"}}.Collect(context.Background(), host, inv)
	if err != nil {
		t.Fatal(err)
	}
	if len(obs) != 2 || obs[0].Type != inventory.TypeHypervisor || obs[0].Hosts[0] != "mid:pve:pve1/101" || obs[1].HostedBy != "mid:pve:pve1" {
		t.Fatalf("%+v", obs)
	}
	if len(inv.Devices) != 2 {
		t.Fatalf("inventory: %d", len(inv.Devices))
	}
	if _, err := (HypervisorCollector{Platform: "proxmox", Port: port, Cred: vault.Secret{Token: "a!b=c"}}).Collect(context.Background(), host, nil); err == nil {
		t.Fatal("missing CA accepted")
	}
}

func TestVSphereInventory(t *testing.T) {
	var closed bool
	host, port, ca := tlsServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/session":
			if u, p, _ := r.BasicAuth(); u != "ro@vsphere.local" || p != "pw" {
				w.WriteHeader(401)
				return
			}
			_, _ = w.Write([]byte(`"sess1"`))
		case r.Header.Get("Vmware-Api-Session-Id") != "sess1":
			w.WriteHeader(401)
		case r.Method == http.MethodDelete:
			closed = true
		case r.URL.Path == "/api/vcenter/host":
			_, _ = w.Write([]byte(`[{"host":"host-1","name":"esx1"}]`))
		case r.URL.Path == "/api/vcenter/vm" && r.URL.Query().Get("hosts") == "host-1":
			_, _ = w.Write([]byte(`[{"vm":"vm-7","name":"db"}]`))
		default:
			w.WriteHeader(404)
		}
	})
	obs, err := HypervisorCollector{Platform: "vsphere", Port: port, CACert: ca, Cred: vault.Secret{Username: "ro@vsphere.local", Password: "pw"}}.Collect(context.Background(), host, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(obs) != 2 || obs[1].Hostname != "db" || obs[1].HostedBy != "mid:vc:host-1" || !closed {
		t.Fatalf("%+v closed=%v", obs, closed)
	}
}
