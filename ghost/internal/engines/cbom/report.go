// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package cbom

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"
)

// ReportFormat identifies the document produced by this engine.
const ReportFormat = "ghost.cbom-report/v1"

// Report is the engine's output: the CBOM (CycloneDX 1.6 shape), the
// weaknesses found, and the migration plan. It holds public material only.
type Report struct {
	Format      string     `json:"format"`
	GeneratedAt string     `json:"generated_at"`
	Level       string     `json:"level"`
	Endpoints   []Endpoint `json:"endpoints"`
	CBOM        BOM        `json:"cbom"`
	Findings    []Finding  `json:"findings"`
	Plan        Plan       `json:"migration_plan"`
	Limits      []string   `json:"limits"`
}

// CycloneDX 1.6 subset (https://cyclonedx.org/capabilities/cbom/): enough
// for the cryptographic-asset components this engine emits.

type BOM struct {
	BOMFormat    string       `json:"bomFormat"`
	SpecVersion  string       `json:"specVersion"`
	SerialNumber string       `json:"serialNumber"`
	Version      int          `json:"version"`
	Metadata     Metadata     `json:"metadata"`
	Components   []Component  `json:"components"`
	Dependencies []Dependency `json:"dependencies,omitempty"`
}

type Metadata struct {
	Timestamp string `json:"timestamp"`
	Tools     struct {
		Components []ToolComponent `json:"components"`
	} `json:"tools"`
}

type ToolComponent struct {
	Type    string `json:"type"`
	Name    string `json:"name"`
	Version string `json:"version"`
}

type Component struct {
	Type             string            `json:"type"` // cryptographic-asset
	BOMRef           string            `json:"bom-ref"`
	Name             string            `json:"name"`
	CryptoProperties *CryptoProperties `json:"cryptoProperties"`
	Properties       []Property        `json:"properties,omitempty"`
}

type Property struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type CryptoProperties struct {
	AssetType             string                 `json:"assetType"` // algorithm, certificate, protocol
	AlgorithmProperties   *AlgorithmProperties   `json:"algorithmProperties,omitempty"`
	CertificateProperties *CertificateProperties `json:"certificateProperties,omitempty"`
	ProtocolProperties    *ProtocolProperties    `json:"protocolProperties,omitempty"`
}

type AlgorithmProperties struct {
	Primitive              string `json:"primitive"`
	ParameterSetIdentifier string `json:"parameterSetIdentifier,omitempty"`
	Curve                  string `json:"curve,omitempty"`
	// NistQuantumSecurityLevel 0: broken by a large quantum computer
	// (Shor's algorithm); 1..5 for post-quantum parameter sets.
	// Nil (omitted) for an algorithm the engine did not recognize.
	NistQuantumSecurityLevel *int `json:"nistQuantumSecurityLevel,omitempty"`
}

type CertificateProperties struct {
	SubjectName           string `json:"subjectName"`
	IssuerName            string `json:"issuerName"`
	NotValidBefore        string `json:"notValidBefore"`
	NotValidAfter         string `json:"notValidAfter"`
	SignatureAlgorithmRef string `json:"signatureAlgorithmRef,omitempty"`
	SubjectPublicKeyRef   string `json:"subjectPublicKeyRef,omitempty"`
	CertificateFormat     string `json:"certificateFormat"`
}

type ProtocolProperties struct {
	Type         string        `json:"type"` // tls
	Version      string        `json:"version"`
	CipherSuites []CipherSuite `json:"cipherSuites,omitempty"`
}

type CipherSuite struct {
	Name string `json:"name"`
}

type Dependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn"`
}

// Limits are listed in every report, so a reader knows what was not looked at.
var reportLimits = []string{
	"Only what a TLS client built on the Go standard library can offer was probed: SSL 2.0/3.0, export and anonymous suites, and server-side preferences are not tested.",
	"The inventory is a snapshot of the configuration seen at the resolved addresses at generation time; a load balancer may route to differently configured backends.",
	"Key establishment is assessed only on active (L2) endpoints; a published certificate (L1) says nothing about the negotiated key exchange.",
	"Code, libraries and configuration files of the client are not inventoried by this engine (architecture §15.1, later phase).",
	"Symmetric ciphers and hashes are listed as seen; they are not part of the migration plan (AES-256 and SHA-256 or stronger remain acceptable).",
}

// buildReport assembles the report. Pure: the same endpoints, basis and
// clock reading always give the same bytes.
func buildReport(level string, eps []Endpoint, basis Basis, now time.Time, version string) Report {
	eps = append([]Endpoint(nil), eps...)
	sort.SliceStable(eps, func(i, j int) bool { return eps[i].Key() < eps[j].Key() })
	for i := range eps {
		sort.Strings(eps[i].Notes)
	}
	limits := append([]string(nil), reportLimits...)
	skipped := 0
	for _, ep := range eps {
		if ep.NotInventoried != "" {
			skipped++
		}
	}
	if skipped > 0 {
		limits = append(limits, fmt.Sprintf("%d endpoint(s) of the token were not inventoried (see not_inventoried): their absence from the findings and the plan says nothing about them.", skipped))
	}
	r := Report{
		Format: ReportFormat, GeneratedAt: now.UTC().Format(time.RFC3339), Level: level,
		Endpoints: eps, Findings: findingsFor(eps), Plan: makePlan(eps, basis), Limits: limits,
	}
	r.CBOM = buildBOM(eps, now, version)
	return r
}

// Marshal encodes the report as indented JSON. Struct field order and sorted
// lists make the encoding canonical.
func (r Report) Marshal() ([]byte, error) { return json.MarshalIndent(r, "", "  ") }

func buildBOM(eps []Endpoint, now time.Time, version string) BOM {
	b := BOM{BOMFormat: "CycloneDX", SpecVersion: "1.6", Version: 1}
	b.Metadata.Timestamp = now.UTC().Format(time.RFC3339)
	b.Metadata.Tools.Components = []ToolComponent{{Type: "application", Name: "GHOST cbom engine", Version: version}}

	comps := map[string]Component{}
	deps := map[string]map[string]bool{}
	dep := func(from, to string) {
		if deps[from] == nil {
			deps[from] = map[string]bool{}
		}
		deps[from][to] = true
	}
	alg := func(primitive, name, param, curve string) string {
		ref := "alg:" + strings.ToLower(strings.NewReplacer(" ", "-", "/", "-").Replace(name+"-"+param))
		if curve != "" {
			ref += "-" + strings.ToLower(curve)
		}
		comps[ref] = Component{
			Type: "cryptographic-asset", BOMRef: ref, Name: name,
			CryptoProperties: &CryptoProperties{AssetType: "algorithm", AlgorithmProperties: &AlgorithmProperties{
				Primitive: primitive, ParameterSetIdentifier: param, Curve: curve,
				NistQuantumSecurityLevel: nistLevel(name),
			}},
			Properties: []Property{{"ghost:quantum_exposed", quantumExposed(primitive, name)}},
		}
		return ref
	}
	for _, ep := range eps {
		var refs []string
		for _, c := range ep.Chain {
			cref := "cert:" + c.SHA256[:32]
			sigRef := alg("signature", c.SignatureAlgorithm, "", "")
			keyRef := alg("pke", c.PublicKeyAlgorithm, fmt.Sprint(c.KeyBits), c.Curve)
			comps[cref] = Component{
				Type: "cryptographic-asset", BOMRef: cref, Name: c.Subject,
				CryptoProperties: &CryptoProperties{AssetType: "certificate", CertificateProperties: &CertificateProperties{
					SubjectName: c.Subject, IssuerName: c.Issuer, NotValidBefore: c.NotBefore, NotValidAfter: c.NotAfter,
					SignatureAlgorithmRef: sigRef, SubjectPublicKeyRef: keyRef, CertificateFormat: "X.509",
				}},
				Properties: []Property{
					{"ghost:role", c.Role}, {"ghost:sha256", c.SHA256}, {"ghost:serial_hex", c.SerialHex},
					{"ghost:days_remaining", fmt.Sprint(c.DaysRemaining)},
				},
			}
			dep(cref, sigRef)
			dep(cref, keyRef)
			refs = append(refs, cref)
		}
		if ep.Source != SourceActive {
			continue
		}
		var group string
		if ep.DefaultGroup != "" {
			prim := "key-agree"
			if strings.Contains(ep.DefaultGroup, "MLKEM") {
				prim = "kem"
			}
			group = alg(prim, ep.DefaultGroup, "", "")
		}
		for _, p := range ep.Protocols {
			if !p.Accepted {
				continue
			}
			pref := "proto:" + ep.Key() + "/" + strings.ReplaceAll(p.Version, " ", "")
			pc := &ProtocolProperties{Type: "tls", Version: strings.TrimPrefix(p.Version, "TLS ")}
			for _, s := range p.CipherSuites {
				pc.CipherSuites = append(pc.CipherSuites, CipherSuite{Name: s})
			}
			comps[pref] = Component{
				Type: "cryptographic-asset", BOMRef: pref, Name: p.Version + " on " + ep.Key(),
				CryptoProperties: &CryptoProperties{AssetType: "protocol", ProtocolProperties: pc},
				Properties: []Property{
					{"ghost:endpoint", ep.Key()}, {"ghost:target", ep.Target}, {"ghost:pq_hybrid_kem", fmt.Sprint(ep.PQHybrid)},
				},
			}
			for _, r := range refs {
				dep(pref, r)
			}
			if group != "" && p.Version == "TLS 1.3" {
				dep(pref, group)
			}
		}
	}
	keys := make([]string, 0, len(comps))
	for k := range comps {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		b.Components = append(b.Components, comps[k])
	}
	from := make([]string, 0, len(deps))
	for k := range deps {
		from = append(from, k)
	}
	sort.Strings(from)
	for _, k := range from {
		b.Dependencies = append(b.Dependencies, Dependency{Ref: k, DependsOn: sortedKeys(deps[k])})
	}
	// The serial number derives from the whole content (components and
	// dependencies), not from a random draw, so the same inventory gives the
	// same document (§13) and a different one a different serial. It is
	// shaped as a name-based UUID (version 5 bits, RFC 9562 variant), as the
	// CycloneDX schema requires.
	content, _ := json.Marshal(struct {
		C []Component
		D []Dependency
	}{b.Components, b.Dependencies})
	sum := sha256.Sum256(content)
	sum[6] = sum[6]&0x0f | 0x50
	sum[8] = sum[8]&0x3f | 0x80
	hexs := hex.EncodeToString(sum[:16])
	b.SerialNumber = "urn:uuid:" + hexs[0:8] + "-" + hexs[8:12] + "-" + hexs[12:16] + "-" + hexs[16:20] + "-" + hexs[20:32]
	return b
}

func nistLevel(name string) *int {
	if name == UnknownAlgorithm {
		return nil
	}
	l := quantumLevel(name)
	return &l
}

// quantumExposed is the ghost:quantum_exposed property: "unknown" for an
// algorithm the engine did not recognize, never a guess.
func quantumExposed(primitive, name string) string {
	if name == UnknownAlgorithm {
		return UnknownAlgorithm
	}
	return fmt.Sprint(quantumLevel(name) == 0 && primitive != "hash")
}

// quantumLevel is the NIST quantum security level of the algorithms this
// engine can meet: 0 for the public-key algorithms broken by Shor's
// algorithm, and for everything else that is not a post-quantum parameter set.
func quantumLevel(name string) int {
	n := strings.ToUpper(name)
	switch {
	case strings.Contains(n, "MLKEM768"):
		return 3 // hybrid: ML-KEM-768 is category 3
	case strings.Contains(n, "MLKEM1024"):
		return 5
	}
	return 0
}
