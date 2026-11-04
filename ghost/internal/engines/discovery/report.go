package discovery

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"sort"
	"strconv"
	"time"
)

// ReportFormat identifies the evidence format.
const ReportFormat = "ghost.discovery.v1"

// Confidence levels (architecture §13).
const (
	ConfConfirmed   = "confirmed"   // the service said so itself
	ConfProbable    = "probable"    // deduced from the port convention
	ConfTheoretical = "theoretical" // open port, nothing known
)

const maxCandidateNames = 50

// Service is one open port and what it exposes by itself.
type Service struct {
	Port         int      `json:"port"`
	Protocol     string   `json:"protocol"`
	Service      string   `json:"service"`
	Confidence   string   `json:"confidence"`
	Banner       string   `json:"banner,omitempty"`
	BannerSHA256 string   `json:"banner_sha256,omitempty"`
	TLS          *TLSInfo `json:"tls,omitempty"`
	Notes        string   `json:"notes,omitempty"`
}

// TLSInfo is what a TLS service shows in its handshake (public material).
type TLSInfo struct {
	Version     string   `json:"version"`
	CipherSuite string   `json:"cipher_suite"`
	LeafSHA256  string   `json:"leaf_sha256,omitempty"`
	Subject     string   `json:"subject,omitempty"`
	Issuer      string   `json:"issuer,omitempty"`
	NotAfter    string   `json:"not_after,omitempty"`
	Names       []string `json:"names,omitempty"`
}

// Host is an address that answered (an open port or a refusal).
type Host struct {
	Address     string    `json:"address"`
	State       string    `json:"state"`
	ClosedPorts int       `json:"closed_ports"`
	Services    []Service `json:"services"`
}

// Relation links endpoints ("ip:port") that share something observable.
type Relation struct {
	Kind    string   `json:"kind"` // shares-certificate, same-banner
	Key     string   `json:"key"`  // SHA-256 of the shared item
	Members []string `json:"members"`
}

// Stats are the counts of the run.
type Stats struct {
	Addresses       int `json:"addresses"`
	PortsPerAddress int `json:"ports_per_address"`
	Attempts        int `json:"attempts"`
	HostsUp         int `json:"hosts_up"`
	Open            int `json:"open"`
	Closed          int `json:"closed"`
	NoResponse      int `json:"no_response"`
	SkippedSilent   int `json:"skipped_silent_host"`
}

// Report is the evidence of one execution. Lists are sorted and the clock is
// injected: the same network gives the same bytes (§13).
type Report struct {
	Format      string     `json:"format"`
	Engine      string     `json:"engine"`
	Version     string     `json:"version"`
	Level       string     `json:"level"`
	GeneratedAt string     `json:"generated_at"`
	Target      string     `json:"target"`
	Method      string     `json:"method"`
	Ports       []int      `json:"ports"`
	RateLimit   int        `json:"rate_limit_per_second"`
	Stats       Stats      `json:"stats"`
	Hosts       []Host     `json:"hosts"`
	Relations   []Relation `json:"relations"`
	// CandidateNames are names seen in certificates. They are candidates
	// (§4.4): nothing is done on them unless a mandate covers them.
	CandidateNames []string `json:"candidate_names"`
	Limits         []string `json:"limits"`
}

// Marshal encodes the report deterministically.
func (r Report) Marshal() ([]byte, error) { return json.MarshalIndent(r, "", "  ") }

func buildReport(now time.Time, target string, hosts []Host, st Stats, rate int, ports []int) Report {
	sort.Slice(hosts, func(i, j int) bool { return addrLess(hosts[i].Address, hosts[j].Address) })
	names := map[string]bool{}
	byCert := map[string][]string{}
	byBanner := map[string][]string{}
	for i := range hosts {
		sort.Slice(hosts[i].Services, func(a, b int) bool { return hosts[i].Services[a].Port < hosts[i].Services[b].Port })
		for _, s := range hosts[i].Services {
			ep := hosts[i].Address + ":" + strconv.Itoa(s.Port)
			if s.TLS != nil {
				if s.TLS.LeafSHA256 != "" {
					byCert[s.TLS.LeafSHA256] = append(byCert[s.TLS.LeafSHA256], ep)
				}
				for _, n := range s.TLS.Names {
					names[n] = true
				}
			}
			if s.BannerSHA256 != "" {
				byBanner[s.BannerSHA256] = append(byBanner[s.BannerSHA256], ep)
			}
		}
	}
	if hosts == nil {
		hosts = []Host{}
	}
	rels := []Relation{}
	collect := func(kind string, m map[string][]string) {
		for k, members := range m {
			if len(members) >= 2 {
				rels = append(rels, Relation{Kind: kind, Key: k, Members: members})
			}
		}
	}
	collect("shares-certificate", byCert)
	collect("same-banner", byBanner)
	sort.Slice(rels, func(i, j int) bool {
		if rels[i].Kind != rels[j].Kind {
			return rels[i].Kind < rels[j].Kind
		}
		return rels[i].Key < rels[j].Key
	})
	cands := make([]string, 0, len(names))
	for n := range names {
		cands = append(cands, n)
	}
	sort.Strings(cands)
	if len(cands) > maxCandidateNames {
		cands = cands[:maxCandidateNames]
	}
	return Report{
		Format: ReportFormat, Engine: Name, Version: Version, Level: "L2",
		GeneratedAt: now.UTC().Format(time.RFC3339), Target: target,
		Method: "one TCP connection per address and port; banner read without sending, or TLS handshake on TLS ports; no request, no credentials",
		Ports:  ports, RateLimit: rate, Stats: st, Hosts: hosts, Relations: rels, CandidateNames: cands,
		Limits: []string{
			"a closed or filtered port is not proof that no service exists: only what answers is mapped",
			"services that stay silent are identified by port convention only (probable)",
			"no server name is presented: virtual hosts are not enumerated",
		},
	}
}

// addrLess orders addresses numerically (textual order would put 10 before 2).
func addrLess(a, b string) bool {
	pa, pb := parseAddr(a), parseAddr(b)
	if pa.IsValid() && pb.IsValid() {
		return pa.Less(pb)
	}
	return a < b
}

func describeTLS(cs tls.ConnectionState) *TLSInfo {
	t := &TLSInfo{Version: tls.VersionName(cs.Version), CipherSuite: tls.CipherSuiteName(cs.CipherSuite)}
	if len(cs.PeerCertificates) > 0 {
		leaf := cs.PeerCertificates[0]
		sum := sha256.Sum256(leaf.Raw)
		t.LeafSHA256 = hex.EncodeToString(sum[:])
		t.Subject = leaf.Subject.CommonName
		t.Issuer = leaf.Issuer.CommonName
		t.NotAfter = leaf.NotAfter.UTC().Format(time.RFC3339)
		t.Names = append([]string(nil), leaf.DNSNames...)
		sort.Strings(t.Names)
		if len(t.Names) > 20 {
			t.Names = t.Names[:20]
		}
	}
	return t
}

func parseAddr(s string) netip.Addr { a, _ := netip.ParseAddr(s); return a }
