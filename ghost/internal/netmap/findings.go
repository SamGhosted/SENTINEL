package netmap

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
)

// Rules of the adapter.
const (
	// RuleDevice records a device found on the network (info).
	RuleDevice = "NETMAP-DEVICE"
	// RuleExposedService flags a service that is usually not meant to be
	// reachable across a network: clear-text administration, file sharing,
	// remote desktop, databases (low to medium).
	RuleExposedService = "NETMAP-EXPOSED-SERVICE"
	// RuleClearTextWeb flags a web service answering in clear text (HTTP
	// with no TLS on that port): what is typed there, passwords included,
	// crosses the network readable (low).
	RuleClearTextWeb = "NETMAP-CLEARTEXT-WEB"
	// RuleVersionDisclosed flags a service announcing its software and
	// version (Server header or banner): it tells anyone which known
	// weaknesses to look for (low).
	RuleVersionDisclosed = "NETMAP-VERSION-DISCLOSED"
	// RuleCertificate flags a TLS certificate that has expired (high) or
	// expires within 30 days (medium), as of the map's generation time.
	RuleCertificate = "NETMAP-CERTIFICATE"
	// RuleOldTLS flags a TLS version older than 1.2 (medium).
	RuleOldTLS = "NETMAP-OLD-TLS"
)

// certSoon is the warning horizon for a certificate about to expire.
const certSoon = 30 * 24 * time.Hour

// versionRE recognizes a banner that carries a version number
// ("nginx/1.25.3", "SimpleHTTP/0.6 Python/3.12", "OpenSSH_9.6").
var versionRE = regexp.MustCompile(`[A-Za-z][A-Za-z0-9._-]*[/_ ]v?[0-9]+\.[0-9]+`)

// derived lists the weaknesses that can be read from what the map already
// observed, without any further traffic: clear-text web, announced version,
// certificate validity, TLS version.
func derived(s Service, generatedAt string) []exposure2 {
	var out []exposure2
	if s.Service == "http" && s.TLS == nil {
		out = append(out, exposure2{RuleClearTextWeb, finding.Low,
			fmt.Sprintf("Web service without encryption (HTTP) on port %d", s.Port)})
	}
	if versionRE.MatchString(s.Banner) {
		out = append(out, exposure2{RuleVersionDisclosed, finding.Low,
			fmt.Sprintf("Software and version announced on port %d", s.Port)})
	}
	if s.TLS != nil {
		if na, err := time.Parse(time.RFC3339, s.TLS.NotAfter); err == nil {
			if now, err := time.Parse(time.RFC3339, generatedAt); err == nil {
				switch {
				case !na.After(now):
					out = append(out, exposure2{RuleCertificate, finding.High,
						fmt.Sprintf("TLS certificate expired on %s (port %d)", na.Format("2006-01-02"), s.Port)})
				case na.Sub(now) <= certSoon:
					out = append(out, exposure2{RuleCertificate, finding.Medium,
						fmt.Sprintf("TLS certificate expires on %s (port %d)", na.Format("2006-01-02"), s.Port)})
				}
			}
		}
		switch s.TLS.Version {
		case "TLS 1.0", "TLS 1.1", "SSL 3.0":
			out = append(out, exposure2{RuleOldTLS, finding.Medium,
				fmt.Sprintf("Outdated TLS version %s on port %d", s.TLS.Version, s.Port)})
		}
	}
	return out
}

type exposure2 struct {
	rule     string
	severity finding.Severity
	title    string
}

type exposure struct {
	severity finding.Severity
	why      string
}

// exposed is keyed by service name (as identified or by convention).
var exposed = map[string]exposure{
	"telnet":     {finding.Medium, "clear-text remote administration"},
	"ftp":        {finding.Low, "clear-text file transfer"},
	"smb":        {finding.Medium, "file sharing"},
	"netbios":    {finding.Medium, "file sharing"},
	"msrpc":      {finding.Medium, "remote procedure calls"},
	"rdp":        {finding.Medium, "remote desktop"},
	"vnc":        {finding.Medium, "remote desktop"},
	"mysql":      {finding.Medium, "database"},
	"postgresql": {finding.Medium, "database"},
	"mssql":      {finding.Medium, "database"},
	"mongodb":    {finding.Medium, "database"},
	"redis":      {finding.Medium, "data store"},
}

// Findings is the adapter to the common representation (§13). It reads the
// map this package produced and leaves it untouched. Each device is one info
// finding on its address; each service that is usually not meant to be
// reachable is one finding on "address:port/tcp". Banners are never copied:
// the proof is a pointer into the map and the digest of the entry.
func Findings(evidence []byte) (finding.Batch, error) {
	if len(evidence) == 0 || len(evidence) > maxEvidenceBytes {
		return finding.Batch{}, errors.New("netmap: evidence is empty or too large")
	}
	var m Map
	dec := json.NewDecoder(bytes.NewReader(evidence))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return finding.Batch{}, fmt.Errorf("netmap: not a network map: %w", err)
	}
	if m.Format != ReportFormat {
		return finding.Batch{}, errors.New("netmap: not a network map")
	}
	sum := sha256.Sum256(evidence)
	repSHA := hex.EncodeToString(sum[:])
	out := []finding.Finding{}
	add := func(target, rule, title string, sev finding.Severity, conf finding.Confidence, ptr string, entry any) error {
		ex, err := json.Marshal(entry)
		if err != nil {
			return err
		}
		fd, err := finding.New(finding.Draft{
			Engine: Name, Technique: Technique, Target: target, Rule: rule, Title: title,
			Severity: sev, Confidence: conf,
			EvidenceOf: finding.Evidence{Ref: finding.Ref(repSHA, ptr), SHA256: finding.Digest(string(ex))},
			ObservedAt: m.GeneratedAt,
		})
		if err != nil {
			return err
		}
		out = append(out, fd)
		return nil
	}
	for di, d := range m.Devices {
		title := "Device found on the network"
		if d.Type != TypeUnknown {
			title += ": " + strings.ReplaceAll(d.Type, "-", " ") + " (" + d.TypeConfidence + ")"
		}
		if err := add(d.Address, RuleDevice, title, finding.Info, finding.Confirmed, fmt.Sprintf("/devices/%d", di), d); err != nil {
			return finding.Batch{}, err
		}
		for si, s := range d.Services {
			name := s.Service
			if name == "unidentified" || name == "" {
				name = conventionName(s.Port)
			}
			conf := finding.Probable
			if s.Confidence == ConfConfirmed {
				conf = finding.Confirmed
			}
			target := fmt.Sprintf("%s:%d/%s", d.Address, s.Port, s.Protocol)
			if strings.Contains(d.Address, ":") {
				target = fmt.Sprintf("[%s]:%d/%s", d.Address, s.Port, s.Protocol)
			}
			ptr := fmt.Sprintf("/devices/%d/services/%d", di, si)
			for _, x := range derived(s, m.GeneratedAt) {
				if err := add(target, x.rule, x.title, x.severity, conf, ptr, s); err != nil {
					return finding.Batch{}, err
				}
			}
			ex, ok := exposed[name]
			if !ok {
				continue
			}
			if err := add(target, RuleExposedService,
				fmt.Sprintf("Service reachable on the network: %s (%s)", name, ex.why), ex.severity, conf,
				fmt.Sprintf("/devices/%d/services/%d", di, si), s); err != nil {
				return finding.Batch{}, err
			}
		}
	}
	finding.Sort(out)
	return finding.Batch{Findings: out, Complete: m.Complete}, nil
}
