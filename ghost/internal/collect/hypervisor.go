// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package collect

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/SamGhosted/SENTINEL/ghost/internal/pqtls"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/inventory"
	"github.com/SamGhosted/SENTINEL/ghost/internal/vault"
)

// HypervisorCollector reads the machines a hypervisor runs (E2), read only:
// Proxmox VE (API token, GET /api2/json/cluster/resources) or VMware vCenter
// (session from a read-only account, GET /api/vcenter/host and
// /api/vcenter/vm). Each host and each VM becomes an inventory observation,
// VMs linked to the host that runs them. HTTPS with the CA the administrator
// gives; no unverified TLS.
type HypervisorCollector struct {
	Platform string // "proxmox" or "vsphere"
	Cred     vault.Secret
	CACert   []byte // PEM; required
	Port     int    // default 8006 (Proxmox), 443 (vSphere)
	Timeout  time.Duration
	Dial     func(ctx context.Context, network, addr string) (net.Conn, error)
}

const maxHypervisorBody = 16 << 20

// Collect reads host and applies the observations to inv (when not nil).
func (h HypervisorCollector) Collect(ctx context.Context, host string, inv *inventory.Inventory) ([]inventory.Observation, error) {
	pool := x509.NewCertPool()
	if len(h.CACert) == 0 || !pool.AppendCertsFromPEM(h.CACert) {
		return nil, errors.New("hypervisor: the server's CA certificate (PEM) is required")
	}
	t := h.Timeout
	if t <= 0 {
		t = time.Minute
	}
	tr := &http.Transport{TLSClientConfig: pqtls.Prefer(&tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}), Proxy: nil}
	if h.Dial != nil {
		tr.DialContext = h.Dial
	}
	c := &http.Client{Timeout: t, Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	var obs []inventory.Observation
	var err error
	switch h.Platform {
	case "proxmox":
		obs, err = h.proxmox(ctx, c, host)
	case "vsphere":
		obs, err = h.vsphere(ctx, c, host)
	default:
		return nil, fmt.Errorf("hypervisor: unknown platform %q (proxmox, vsphere)", h.Platform)
	}
	if err != nil {
		return nil, err
	}
	if inv != nil {
		for _, o := range obs {
			inv.Apply(o)
		}
	}
	return obs, nil
}

func (h HypervisorCollector) base(host string, def int) string {
	p := h.Port
	if p == 0 {
		p = def
	}
	return "https://" + net.JoinHostPort(host, fmt.Sprint(p))
}

func getJSON(ctx context.Context, c *http.Client, method, u string, hdr http.Header, v any) error {
	req, err := http.NewRequestWithContext(ctx, method, u, nil)
	if err != nil {
		return err
	}
	for k, vs := range hdr {
		req.Header[k] = vs
	}
	resp, err := c.Do(req) // #nosec G704 -- hypervisor address from the inventory, scope-checked dialer
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxHypervisorBody+1))
	if err != nil {
		return err
	}
	if len(body) > maxHypervisorBody {
		return errors.New("hypervisor: response too large")
	}
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("hypervisor: %s %s: HTTP %d", method, req.URL.Path, resp.StatusCode)
	}
	return json.Unmarshal(body, v)
}

// proxmox: the token is "user@realm!tokenid=secret" (PVEAPIToken).
func (h HypervisorCollector) proxmox(ctx context.Context, c *http.Client, host string) ([]inventory.Observation, error) {
	if h.Cred.Token == "" || !strings.Contains(h.Cred.Token, "!") {
		return nil, errors.New("hypervisor: Proxmox needs an API token user@realm!id=secret (PVEAuditor role)")
	}
	var res struct {
		Data []struct {
			Type, Node, Name, Status string
			VMID                     int `json:"vmid"`
		} `json:"data"`
	}
	hdr := http.Header{"Authorization": {"PVEAPIToken=" + h.Cred.Token}}
	if err := getJSON(ctx, c, http.MethodGet, h.base(host, 8006)+"/api2/json/cluster/resources", hdr, &res); err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	nodes := map[string]*inventory.Observation{}
	var vms []inventory.Observation
	for _, r := range res.Data {
		switch r.Type {
		case "node":
			nodes[r.Node] = &inventory.Observation{Source: "proxmox", Seen: now, MachineID: "pve:" + r.Node, Hostname: r.Node, Type: inventory.TypeHypervisor, OS: "Proxmox VE", Confidence: inventory.Confirmed}
		case "qemu", "lxc":
			id := fmt.Sprintf("pve:%s/%d", r.Node, r.VMID)
			vms = append(vms, inventory.Observation{Source: "proxmox", Seen: now, MachineID: id, Hostname: clip(r.Name), Type: inventory.TypeVM, HostedBy: "mid:pve:" + r.Node, Confidence: inventory.Confirmed})
		}
	}
	return link(nodes, vms, host), nil
}

func (h HypervisorCollector) vsphere(ctx context.Context, c *http.Client, host string) ([]inventory.Observation, error) {
	if h.Cred.Username == "" || h.Cred.Password == "" {
		return nil, errors.New("hypervisor: vCenter needs a read-only account")
	}
	base := h.base(host, 443)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/api/session", nil)
	if err != nil {
		return nil, err
	}
	req.SetBasicAuth(h.Cred.Username, h.Cred.Password)
	resp, err := c.Do(req) // #nosec G704 -- hypervisor address from the inventory, scope-checked dialer
	if err != nil {
		return nil, err
	}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	var session string
	if resp.StatusCode/100 != 2 || json.Unmarshal(raw, &session) != nil || session == "" {
		return nil, fmt.Errorf("hypervisor: vCenter session refused (HTTP %d)", resp.StatusCode)
	}
	hdr := http.Header{"Vmware-Api-Session-Id": {session}}
	defer func() {
		r, err := http.NewRequestWithContext(context.WithoutCancel(ctx), http.MethodDelete, base+"/api/session", nil)
		if err == nil {
			r.Header = hdr
			if resp, err := c.Do(r); err == nil { // #nosec G704 -- same server
				_ = resp.Body.Close()
			}
		}
	}()
	var hosts []struct{ Host, Name string }
	if err := getJSON(ctx, c, http.MethodGet, base+"/api/vcenter/host", hdr, &hosts); err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	nodes := map[string]*inventory.Observation{}
	for _, x := range hosts {
		nodes[x.Host] = &inventory.Observation{Source: "vsphere", Seen: now, MachineID: "vc:" + x.Host, Hostname: clip(x.Name), Type: inventory.TypeHypervisor, OS: "VMware ESXi", Confidence: inventory.Confirmed}
	}
	var vms []inventory.Observation
	for id := range nodes {
		var list []struct{ VM, Name string }
		if err := getJSON(ctx, c, http.MethodGet, base+"/api/vcenter/vm?hosts="+url.QueryEscape(id), hdr, &list); err != nil {
			return nil, err
		}
		for _, v := range list {
			vms = append(vms, inventory.Observation{Source: "vsphere", Seen: now, MachineID: "vc:" + v.VM, Hostname: clip(v.Name), Type: inventory.TypeVM, HostedBy: "mid:vc:" + id, Confidence: inventory.Confirmed})
		}
	}
	return link(nodes, vms, host), nil
}

// link fills each host's Hosts with the inventory IDs of its VMs.
func link(nodes map[string]*inventory.Observation, vms []inventory.Observation, _ string) []inventory.Observation {
	for _, v := range vms {
		for _, n := range nodes {
			if "mid:"+n.MachineID == v.HostedBy {
				n.Hosts = append(n.Hosts, "mid:"+v.MachineID)
			}
		}
	}
	var out []inventory.Observation
	for _, n := range nodes {
		out = append(out, *n)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].MachineID < out[j].MachineID })
	return append(out, vms...)
}
