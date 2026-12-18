// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package netmap_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/app"
	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/egress"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/discovery"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/fingerprint"
	"github.com/SamGhosted/SENTINEL/ghost/internal/mandate"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/netmap"
	"github.com/SamGhosted/SENTINEL/ghost/internal/orchestrator"
	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
)

// The end-to-end test drives the production assembly (decision point, egress,
// ledger) with the real discovery and fingerprint engines against local
// listeners on TEST-NET-1 (the egress controller refuses loopback). It is
// skipped when 192.0.2.3 cannot be bound on this machine.
const testHost = "192.0.2.3"

type keys map[string]mandate.SignerKey

func (k keys) SignerKey(_ context.Context, org, id string) (mandate.SignerKey, error) {
	if sk, ok := k[org+"/"+id]; ok {
		return sk, nil
	}
	return mandate.SignerKey{}, mandate.ErrKeyNotFound
}

func listen(t *testing.T, serve func(net.Conn)) (port int, accepted *atomic.Int64) {
	t.Helper()
	ln, err := net.Listen("tcp", net.JoinHostPort(testHost, "0"))
	if err != nil {
		t.Skipf("cannot listen on %s: %v", testHost, err)
	}
	accepted = new(atomic.Int64)
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			go func() {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				serve(c)
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, accepted
}

type rig struct {
	a    *app.App
	disc *discovery.Engine
	fp   *fingerprint.Engine
}

func newRig(t *testing.T, assetCIDR, mandateRange string) *rig {
	t.Helper()
	now := time.Now().UTC()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	st := policy.NewMemStore()
	st.PutAsset(model.Asset{ID: "a-net", OrgID: "org1", Kind: model.AssetIPRange, Identifier: assetCIDR})
	st.PutProof(model.OwnershipProof{AssetID: "a-net", Method: model.ProofDNSTXT,
		VerifiedAt: now.Add(-time.Hour), ExpiresAt: now.Add(time.Hour), Valid: true})
	st.AddOperator("m1", "alice")
	discovery.Register(st)
	fingerprint.Register(st)
	r := &rig{}
	dir := t.TempDir()
	a, err := app.New(app.Config{
		DataDir: dir, KeyPath: filepath.Join(dir, "k", "dev.key"), Stores: st,
		MandateKeys: keys{"org1/k1": {OrgID: "org1", Signer: "officer", KeyID: "k1", PublicKey: pub}},
		Dialer:      net.Dialer{Timeout: time.Second},
		Engines: []app.EngineFactory{
			func(c *egress.Controller) orchestrator.Engine {
				r.disc = discovery.Factory(discovery.Config{BannerWait: 200 * time.Millisecond})(c).(*discovery.Engine)
				return r.disc
			},
			func(c *egress.Controller) orchestrator.Engine {
				r.fp = fingerprint.Factory(fingerprint.Config{ReadTimeout: 300 * time.Millisecond})(c).(*fingerprint.Engine)
				return r.fp
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	r.a = a
	m := model.Mandate{
		ID: "m1", OrgID: "org1", AssetIDs: []string{"a-net"}, MaxLevel: model.L2, Version: 1,
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		Rules: model.RulesOfEngagement{MaxRequestsPerSecond: 400, SOCContact: "soc@client.invalid"},
	}
	sig, err := mandate.Sign(m, "officer", "k1", priv, now)
	if err != nil {
		t.Fatal(err)
	}
	m.Signatories = []model.Signature{sig}
	if err := a.Mandates.Publish(context.Background(), m, now); err != nil {
		t.Fatal(err)
	}
	return r
}

func (r *rig) driver() *netmap.Driver {
	return &netmap.Driver{
		Discovery: r.disc, Fingerprint: r.fp,
		Submit: func(ctx context.Context, req model.ActionRequest) (netmap.Outcome, error) {
			out, err := r.a.Submit(ctx, req)
			if err != nil {
				return netmap.Outcome{}, err
			}
			return netmap.Outcome{Status: string(out.Status), Reasons: out.Decision.Reasons, Evidence: out.Result.Evidence}, nil
		},
	}
}

func TestEndToEnd(t *testing.T) {
	var sshRecv atomic.Int64
	sshPort, _ := listen(t, func(c net.Conn) {
		_, _ = c.Write([]byte("SSH-2.0-OpenSSH_9.6 Ubuntu-3ubuntu13\r\n"))
		buf := make([]byte, 16)
		_ = c.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		n, _ := c.Read(buf)
		sshRecv.Add(int64(n))
	})
	var bodyLeak atomic.Bool
	printerPort, _ := listen(t, func(c net.Conn) {
		buf := make([]byte, 2048)
		n, _ := c.Read(buf)
		if n == 0 {
			return // the discovery pass connects and sends nothing
		}
		if !strings.HasPrefix(string(buf[:n]), "HEAD / HTTP/1.1\r\n") {
			bodyLeak.Store(true)
		}
		_, _ = c.Write([]byte("HTTP/1.1 200 OK\r\nServer: HP LaserJet Embedded\r\nContent-Length: 11\r\n\r\nBODY-SECRET"))
	})
	var closedPort int
	if ln, err := net.Listen("tcp", net.JoinHostPort(testHost, "0")); err == nil {
		closedPort = ln.Addr().(*net.TCPAddr).Port
		_ = ln.Close()
	}

	r := newRig(t, "192.0.2.0/28", "192.0.2.0/28")
	d := r.driver()
	fixed := time.Date(2026, 5, 1, 10, 0, 0, 0, time.UTC)
	d.Clock = func() time.Time { return fixed }
	p := netmap.Params{
		MandateID: "m1", RequestedBy: "alice", Range: "192.0.2.0/28", RunID: "e2e",
		Ports: []int{sshPort, printerPort, closedPort}, HTTPPorts: []int{printerPort}, Rate: 20,
	}
	data, m, err := d.Map(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	var dev *netmap.Device
	for i := range m.Devices {
		if m.Devices[i].Address == testHost {
			dev = &m.Devices[i]
		}
	}
	if dev == nil || len(dev.Services) != 2 {
		t.Fatalf("devices: %+v", m.Devices)
	}
	by := map[int]netmap.Service{}
	for _, s := range dev.Services {
		by[s.Port] = s
	}
	if s := by[sshPort]; s.Service != "ssh" || s.Confidence != "confirmed" || s.Version != "OpenSSH_9.6" || !strings.Contains(s.Banner, "Ubuntu") {
		t.Errorf("ssh: %+v", s)
	}
	if s := by[printerPort]; s.Service != "http" || s.Banner != "HP LaserJet Embedded" {
		t.Errorf("printer web: %+v", s)
	}
	if dev.Type != netmap.TypePrinter || dev.TypeConfidence != "probable" {
		t.Errorf("type %s (%s), basis %v", dev.Type, dev.TypeConfidence, dev.TypeBasis)
	}
	foundUbuntu := false
	for _, h := range dev.OSHints {
		foundUbuntu = foundUbuntu || h.OS == "ubuntu"
	}
	if !foundUbuntu {
		t.Errorf("os hints: %+v", dev.OSHints)
	}
	if !m.Complete || m.Stats.DiscoveryChunks != 1 || m.Stats.Fingerprinted != 1 {
		t.Errorf("stats: %+v complete=%v", m.Stats, m.Complete)
	}
	if strings.Contains(string(data), "BODY-SECRET") || sshRecv.Load() != 0 || bodyLeak.Load() {
		t.Error("the run sent something unexpected or leaked a body")
	}
	// Every address of the map is inside the range.
	pre := net.IPNet{IP: net.ParseIP("192.0.2.0"), Mask: net.CIDRMask(28, 32)}
	for _, dv := range m.Devices {
		if !pre.Contains(net.ParseIP(dv.Address)) {
			t.Errorf("device outside the range: %s", dv.Address)
		}
	}
	// Findings.
	b, err := netmap.Findings(data)
	if err != nil {
		t.Fatal(err)
	}
	devFindings := 0
	for _, f := range b.Findings {
		if f.Rule == netmap.RuleDevice {
			devFindings++
		}
	}
	if devFindings != len(m.Devices) || !b.Complete {
		t.Errorf("findings: %d device findings for %d devices", devFindings, len(m.Devices))
	}

	// Reproducible: same network, same clock, same bytes.
	_, m2, err := d.Map(context.Background(), netmap.Params{
		MandateID: "m1", RequestedBy: "alice", Range: "192.0.2.0/28", RunID: "e2e2",
		Ports: []int{sshPort, printerPort, closedPort}, HTTPPorts: []int{printerPort}, Rate: 20,
	})
	if err != nil {
		t.Fatal(err)
	}
	// (the sources hold the engines' own digests, which carry their own
	// timestamps: the reproducible part is what the map says about devices).
	a, _ := json.Marshal(m.Devices)
	b2, _ := json.Marshal(m2.Devices)
	if string(a) != string(b2) || m.GeneratedAt != m2.GeneratedAt {
		t.Error("same network gave different maps")
	}

	// The ledger holds a decision and an execution for every request, before
	// and after, verified; and nothing outside the range was ever requested.
	if err := r.a.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	pemData, err := os.ReadFile(r.a.PubPath)
	if err != nil {
		t.Fatal(err)
	}
	ks, err := audit.ParsePublicKeysPEM(pemData)
	if err != nil {
		t.Fatal(err)
	}
	kinds := map[string]int{}
	if _, err := audit.ReadVerified(r.a.Dir, ks, nil, func(e audit.Entry) error { kinds[e.Event.Kind]++; return nil }); err != nil {
		t.Fatalf("ledger invalid: %v", err)
	}
	if kinds["execution.start"] < 4 || kinds["execution.start"] != kinds["decision"] {
		t.Errorf("ledger kinds: %v", kinds)
	}
	t.Logf("ledger: %v; devices=%d services=%d port(ssh)=%s", kinds, len(m.Devices), m.Stats.Services, strconv.Itoa(sshPort))
}

func TestOutOfMandateRangeIsRefusedAndNoMapProduced(t *testing.T) {
	if ln, err := net.Listen("tcp", net.JoinHostPort(testHost, "0")); err != nil {
		t.Skip(err)
	} else {
		_ = ln.Close()
	}
	// The mandate only covers 192.0.2.0/30; the objective asks for the /28.
	r := newRig(t, "192.0.2.0/30", "")
	_, m, err := r.driver().Map(context.Background(), netmap.Params{
		MandateID: "m1", RequestedBy: "alice", Range: "192.0.2.0/28", RunID: "x", Ports: []int{9}, Rate: 20,
	})
	if err == nil || len(m.Devices) != 0 {
		t.Fatalf("a range outside the mandate must stop the run: err=%v", err)
	}
	if !strings.Contains(err.Error(), "no map produced") {
		t.Errorf("error: %v", err)
	}
}
