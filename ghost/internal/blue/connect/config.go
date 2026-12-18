// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package connect

import (
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Kind of connector.
type Kind string

const (
	KindSyslog    Kind = "syslog"
	KindNetFlow   Kind = "netflow"
	KindFile      Kind = "file"
	KindEDR       Kind = "edr"
	KindSimulated Kind = "simulated"
	// KindAgent receives GHOST agents' events over HTTPS with mutual TLS,
	// acknowledged once the collector has handled them (A1).
	KindAgent Kind = "agent"
)

// Spec is one connector, as read from the environment. Token is a secret:
// it is never printed (String omits it).
type Spec struct {
	Kind     Kind
	Source   string
	Network  string
	Addr     string
	Allow    []netip.Prefix
	Format   Format
	Path     string
	Host     string
	URL      string
	Token    string
	Interval time.Duration
	// Scripts watches the external script domains of a probed page.
	Scripts bool
	// Syslog over mutual TLS: server certificate and key, client CA (file
	// paths) and the declared sensor identities.
	TLSCert, TLSKey, TLSClientCA string
	Sensors                      []string
	// Revoked is the agents' revocation list written by the console (B6).
	Revoked string
	// REST API connectors (B10, B11): resource read, Microsoft tenant,
	// application ID, Azure subscription, CA file of a Kubernetes API
	// server. URL is the API base (optional for Microsoft), Token the
	// secret read from the variable named by secret=.
	Resource, Tenant, ClientID, Subscription, CAFile string
}

// String describes the spec without its secret.
func (s Spec) String() string {
	switch s.Kind {
	case KindSyslog, KindNetFlow:
		if s.Network == "tls" {
			return fmt.Sprintf("%s %s on tls/%s (mutual TLS, %d sensor(s))", s.Kind, s.Source, s.Addr, len(s.Sensors))
		}
		return fmt.Sprintf("%s %s on %s/%s", s.Kind, s.Source, s.Network, s.Addr)
	case KindAgent:
		return fmt.Sprintf("agent %s on https/%s (mutual TLS, %d agent(s))", s.Source, s.Addr, len(s.Sensors))
	case KindFile:
		return fmt.Sprintf("file %s (%s) %s", s.Source, s.Format, s.Path)
	case KindEDR:
		return fmt.Sprintf("edr %s polling %s every %v", s.Source, redact(s.URL), s.Interval)
	case KindAPI:
		return fmt.Sprintf("api %s reading %s every %v", s.Source, s.Resource, s.Interval)
	case KindProbe:
		return fmt.Sprintf("probe %s checking %s every %v", s.Source, redact(s.URL), s.Interval)
	default:
		return fmt.Sprintf("simulated %s (%s) about %s", s.Source, s.Format, s.Host)
	}
}

func redact(raw string) string {
	if i := strings.IndexAny(raw, "?#"); i >= 0 {
		return raw[:i]
	}
	return raw
}

// Environment variables (documented in .env.example).
const (
	EnvSyslogSource  = "GHOST_BLUE_SYSLOG_SOURCE"
	EnvSyslogListen  = "GHOST_BLUE_SYSLOG_LISTEN"
	EnvSyslogNetwork = "GHOST_BLUE_SYSLOG_PROTOCOL"
	EnvSyslogAllow   = "GHOST_BLUE_SYSLOG_ALLOW"
	// Syslog over mutual TLS (GHOST_BLUE_SYSLOG_PROTOCOL=tls).
	EnvSyslogTLSCert     = "GHOST_BLUE_SYSLOG_TLS_CERT"
	EnvSyslogTLSKey      = "GHOST_BLUE_SYSLOG_TLS_KEY" // #nosec G101 -- the name of a variable holding a path
	EnvSyslogTLSClientCA = "GHOST_BLUE_SYSLOG_TLS_CLIENT_CA"
	EnvSyslogSensors     = "GHOST_BLUE_SYSLOG_SENSORS"
	// GHOST agents over HTTPS with mutual TLS (A1).
	EnvAgentSource   = "GHOST_BLUE_AGENT_SOURCE"
	EnvAgentListen   = "GHOST_BLUE_AGENT_LISTEN"
	EnvAgentAllow    = "GHOST_BLUE_AGENT_ALLOW"
	EnvAgentTLSCert  = "GHOST_BLUE_AGENT_TLS_CERT"
	EnvAgentTLSKey   = "GHOST_BLUE_AGENT_TLS_KEY" // #nosec G101 -- the name of a variable holding a path
	EnvAgentClientCA = "GHOST_BLUE_AGENT_TLS_CLIENT_CA"
	EnvAgentNames    = "GHOST_BLUE_AGENTS"
	EnvAgentRevoked  = "GHOST_BLUE_AGENT_REVOKED"
	EnvFlowSource    = "GHOST_BLUE_NETFLOW_SOURCE"
	EnvFlowListen    = "GHOST_BLUE_NETFLOW_LISTEN"
	EnvFlowAllow     = "GHOST_BLUE_NETFLOW_ALLOW"
	EnvFlowHost      = "GHOST_BLUE_NETFLOW_HOST"
	// sFlow v5 agents (switches): a second flow listener (E4).
	EnvSFlowSource = "GHOST_BLUE_SFLOW_SOURCE"
	EnvSFlowListen = "GHOST_BLUE_SFLOW_LISTEN"
	EnvSFlowAllow  = "GHOST_BLUE_SFLOW_ALLOW"
	EnvSFlowHost   = "GHOST_BLUE_SFLOW_HOST"
	EnvFiles       = "GHOST_BLUE_FILES"
	EnvEDRSource   = "GHOST_BLUE_EDR_SOURCE"
	EnvEDRURL      = "GHOST_BLUE_EDR_URL"
	EnvEDRToken    = "GHOST_BLUE_EDR_TOKEN" // #nosec G101 -- the name of a variable, not a credential
	EnvEDRPoll     = "GHOST_BLUE_EDR_POLL_SECONDS"
	EnvSimulate    = "GHOST_BLUE_SIMULATE"
	// EnvProbes lists website probes: "source=…,url=https://…,host=…[,every=SECONDS]"
	// separated by ";" (availability and certificate, audit AUD-04).
	EnvProbes = "GHOST_BLUE_PROBES"
	// EnvAPIs lists REST API connectors (B10, B11), separated by ";":
	// "source=…,resource=entra-signins,tenant=…,client=…,secret=GHOST_BLUE_SECRET_X[,subscription=…][,base=https://…][,ca=FILE][,every=SECONDS]".
	// The secret itself is in the variable named by secret=, never in the list.
	EnvAPIs = "GHOST_BLUE_APIS"
)

// KindAPI is a REST API read through the connector SDK.
const KindAPI Kind = "api"

var secretVarRE = regexp.MustCompile(`^GHOST_BLUE_SECRET_[A-Z0-9_]{1,40}$`)

var idRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// FromEnv reads the connectors from the environment. Anything malformed is
// an error (the instance must not start half configured). A secret never
// appears in an error.
func FromEnv(getenv func(string) string) ([]Spec, error) {
	var specs []Spec
	if src := getenv(EnvSyslogSource); src != "" || getenv(EnvSyslogListen) != "" {
		network := getenv(EnvSyslogNetwork)
		if network == "" {
			network = "udp"
		}
		listenNet := network
		if network == "tls" {
			listenNet = "tcp" // the address checks are those of TCP
		}
		s, err := listenerSpec(KindSyslog, src, listenNet, getenv(EnvSyslogListen), getenv(EnvSyslogAllow))
		if err != nil {
			return nil, err
		}
		s.Network = network
		s.Format = FormatSyslog
		if network == "tls" {
			s.TLSCert, s.TLSKey, s.TLSClientCA = getenv(EnvSyslogTLSCert), getenv(EnvSyslogTLSKey), getenv(EnvSyslogTLSClientCA)
			for _, id := range strings.Split(getenv(EnvSyslogSensors), ",") {
				if id = strings.TrimSpace(id); id != "" {
					if !sensorRE.MatchString(id) {
						return nil, fmt.Errorf("connect: %s: invalid sensor identity %q", EnvSyslogSensors, id)
					}
					s.Sensors = append(s.Sensors, id)
				}
			}
			if s.TLSCert == "" || s.TLSKey == "" || s.TLSClientCA == "" || len(s.Sensors) == 0 {
				return nil, fmt.Errorf("connect: syslog over TLS needs %s, %s, %s and %s", EnvSyslogTLSCert, EnvSyslogTLSKey, EnvSyslogTLSClientCA, EnvSyslogSensors)
			}
		} else if getenv(EnvSyslogSensors) != "" || getenv(EnvSyslogTLSCert) != "" {
			return nil, fmt.Errorf("connect: sensors and certificates need %s=tls", EnvSyslogNetwork)
		}
		specs = append(specs, s)
	}
	if src := getenv(EnvAgentSource); src != "" || getenv(EnvAgentListen) != "" {
		s, err := listenerSpec(KindAgent, src, "tcp", getenv(EnvAgentListen), getenv(EnvAgentAllow))
		if err != nil {
			return nil, err
		}
		s.Network = "https"
		s.TLSCert, s.TLSKey, s.TLSClientCA = getenv(EnvAgentTLSCert), getenv(EnvAgentTLSKey), getenv(EnvAgentClientCA)
		s.Revoked = getenv(EnvAgentRevoked)
		for _, id := range strings.Split(getenv(EnvAgentNames), ",") {
			if id = strings.TrimSpace(id); id != "" {
				if id != "*" && !sensorRE.MatchString(id) {
					return nil, fmt.Errorf("connect: %s: invalid agent identity %q", EnvAgentNames, id)
				}
				s.Sensors = append(s.Sensors, id)
			}
		}
		if s.TLSCert == "" || s.TLSKey == "" || s.TLSClientCA == "" || len(s.Sensors) == 0 {
			return nil, fmt.Errorf("connect: the agent connector needs %s, %s, %s and %s", EnvAgentTLSCert, EnvAgentTLSKey, EnvAgentClientCA, EnvAgentNames)
		}
		specs = append(specs, s)
	}
	if src := getenv(EnvFlowSource); src != "" || getenv(EnvFlowListen) != "" {
		s, err := listenerSpec(KindNetFlow, src, "udp", getenv(EnvFlowListen), getenv(EnvFlowAllow))
		if err != nil {
			return nil, err
		}
		s.Format, s.Host = FormatNetFlow5, getenv(EnvFlowHost)
		specs = append(specs, s)
	}
	if src := getenv(EnvSFlowSource); src != "" || getenv(EnvSFlowListen) != "" {
		s, err := listenerSpec(KindNetFlow, src, "udp", getenv(EnvSFlowListen), getenv(EnvSFlowAllow))
		if err != nil {
			return nil, err
		}
		s.Format, s.Host = FormatSFlow, getenv(EnvSFlowHost)
		specs = append(specs, s)
	}
	if v := getenv(EnvFiles); v != "" {
		for _, item := range strings.Split(v, ";") {
			kv, err := pairs(item, EnvFiles, "source", "format", "path", "host")
			if err != nil {
				return nil, err
			}
			s := Spec{Kind: KindFile, Source: kv["source"], Format: Format(kv["format"]), Path: kv["path"], Host: kv["host"]}
			if !idRE.MatchString(s.Source) || s.Path == "" {
				return nil, fmt.Errorf("connect: %s: each file needs source and path", EnvFiles)
			}
			if _, ok := AdapterFor(s.Format); !ok {
				return nil, fmt.Errorf("connect: %s: unknown format %q", EnvFiles, s.Format)
			}
			if NeedsHost(s.Format) && s.Host == "" {
				// The format does not name the device: the record is
				// attributed to the declared asset.
				return nil, fmt.Errorf("connect: %s: a %s file needs host (the asset identifier)", EnvFiles, s.Format)
			}
			specs = append(specs, s)
		}
	}
	if src, u := getenv(EnvEDRSource), getenv(EnvEDRURL); src != "" || u != "" {
		s := Spec{Kind: KindEDR, Source: src, URL: u, Token: getenv(EnvEDRToken), Format: FormatEDR, Interval: 30 * time.Second}
		if !idRE.MatchString(src) || u == "" || s.Token == "" {
			return nil, fmt.Errorf("connect: %s, %s and %s are all required for the EDR connector", EnvEDRSource, EnvEDRURL, EnvEDRToken)
		}
		if p := getenv(EnvEDRPoll); p != "" {
			n, err := strconv.Atoi(p)
			if err != nil || n < 5 || n > 3600 {
				return nil, fmt.Errorf("connect: %s must be between 5 and 3600", EnvEDRPoll)
			}
			s.Interval = time.Duration(n) * time.Second
		}
		if _, err := NewPoll(PollConfig{URL: u, Token: s.Token, Clock: fixedClock{}}); err != nil {
			return nil, err
		}
		specs = append(specs, s)
	}
	if v := getenv(EnvProbes); v != "" {
		for _, item := range strings.Split(v, ";") {
			kv, err := pairs(item, EnvProbes, "source", "url", "host", "every", "scripts")
			if err != nil {
				return nil, err
			}
			s := Spec{Kind: KindProbe, Source: kv["source"], URL: kv["url"], Host: kv["host"], Interval: time.Minute}
			switch kv["scripts"] {
			case "", "0", "no":
			case "1", "yes":
				s.Scripts = true
			default:
				return nil, fmt.Errorf("connect: %s: scripts must be yes or no", EnvProbes)
			}
			if !idRE.MatchString(s.Source) || s.URL == "" || s.Host == "" {
				return nil, fmt.Errorf("connect: %s: each probe needs source, url and host", EnvProbes)
			}
			if e := kv["every"]; e != "" {
				n, err := strconv.Atoi(e)
				if err != nil {
					return nil, fmt.Errorf("connect: %s: every must be a number of seconds", EnvProbes)
				}
				s.Interval = time.Duration(n) * time.Second
			}
			if _, err := NewProbe(ProbeConfig{URL: s.URL, Host: s.Host, Interval: s.Interval, Clock: fixedClock{}}); err != nil {
				return nil, fmt.Errorf("%w (%s)", err, EnvProbes)
			}
			specs = append(specs, s)
		}
	}
	if v := getenv(EnvAPIs); v != "" {
		for _, item := range strings.Split(v, ";") {
			kv, err := pairs(item, EnvAPIs, "source", "resource", "tenant", "client", "secret", "subscription", "base", "ca", "every")
			if err != nil {
				return nil, err
			}
			s := Spec{Kind: KindAPI, Source: kv["source"], Resource: kv["resource"], Tenant: kv["tenant"], ClientID: kv["client"],
				Subscription: kv["subscription"], URL: kv["base"], CAFile: kv["ca"], Interval: time.Minute}
			if !idRE.MatchString(s.Source) {
				return nil, fmt.Errorf("connect: %s: each API connector needs a source", EnvAPIs)
			}
			if !secretVarRE.MatchString(kv["secret"]) {
				return nil, fmt.Errorf("connect: %s: secret= must name a GHOST_BLUE_SECRET_… variable", EnvAPIs)
			}
			if s.Token = getenv(kv["secret"]); s.Token == "" {
				return nil, fmt.Errorf("connect: %s: the variable %s is empty", EnvAPIs, kv["secret"])
			}
			if e := kv["every"]; e != "" {
				n, err := strconv.Atoi(e)
				if err != nil || n < 30 || n > 86400 {
					return nil, fmt.Errorf("connect: %s: every must be between 30 and 86400 seconds", EnvAPIs)
				}
				s.Interval = time.Duration(n) * time.Second
			}
			if _, err := NewAPIFromSpec(s, "", fixedClock{}); err != nil {
				return nil, fmt.Errorf("%w (%s)", err, EnvAPIs)
			}
			specs = append(specs, s)
		}
	}
	if v := getenv(EnvSimulate); v != "" {
		for _, item := range strings.Split(v, ";") {
			kv, err := pairs(item, EnvSimulate, "source", "format", "host")
			if err != nil {
				return nil, err
			}
			s := Spec{Kind: KindSimulated, Source: kv["source"], Format: Format(kv["format"]), Host: kv["host"]}
			if !idRE.MatchString(s.Source) || s.Host == "" {
				return nil, fmt.Errorf("connect: %s: each simulation needs source and host", EnvSimulate)
			}
			if _, err := NewSimulated(SimConfig{Format: s.Format, Host: s.Host, Clock: fixedClock{}}); err != nil {
				return nil, err
			}
			specs = append(specs, s)
		}
	}
	seen := map[string]bool{}
	for _, s := range specs {
		if seen[s.Source] {
			return nil, fmt.Errorf("connect: source %q fed by two connectors", s.Source)
		}
		seen[s.Source] = true
	}
	return specs, nil
}

func listenerSpec(k Kind, src, network, addr, allow string) (Spec, error) {
	s := Spec{Kind: k, Source: src, Network: network, Addr: addr}
	if !idRE.MatchString(src) {
		return Spec{}, fmt.Errorf("connect: %s connector: a declared source ID is required", k)
	}
	if network != "udp" && network != "tcp" {
		return Spec{}, fmt.Errorf("connect: %s connector: protocol must be udp or tcp", k)
	}
	host, p, err := net.SplitHostPort(addr)
	if err != nil {
		return Spec{}, fmt.Errorf("connect: %s connector: listen address must be host:port", k)
	}
	if n, err := strconv.Atoi(p); err != nil || n < 0 || n > 65535 {
		return Spec{}, fmt.Errorf("connect: %s connector: invalid port", k)
	}
	if host != "" {
		if _, err := netip.ParseAddr(host); err != nil {
			return Spec{}, fmt.Errorf("connect: %s connector: listen on an IP address", k)
		}
	}
	for _, a := range strings.Split(allow, ",") {
		a = strings.TrimSpace(a)
		if a == "" {
			continue
		}
		pfx, err := netip.ParsePrefix(a)
		if err != nil {
			ip, ierr := netip.ParseAddr(a)
			if ierr != nil {
				return Spec{}, fmt.Errorf("connect: %s connector: %q is not an address or a prefix", k, a)
			}
			ip = ip.Unmap()
			pfx = netip.PrefixFrom(ip, ip.BitLen())
		}
		s.Allow = append(s.Allow, pfx.Masked())
	}
	if len(s.Allow) == 0 {
		return Spec{}, fmt.Errorf("connect: %s connector: the allowed senders are required", k)
	}
	return s, nil
}

// pairs reads "key=value,key=value" with only the given keys.
func pairs(item, env string, keys ...string) (map[string]string, error) {
	out := map[string]string{}
	for _, p := range strings.Split(item, ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(p), "=")
		if !ok {
			return nil, fmt.Errorf("connect: %s: expected key=value", env)
		}
		known := false
		for _, x := range keys {
			known = known || x == k
		}
		if !known {
			return nil, fmt.Errorf("connect: %s: unknown key %q", env, k)
		}
		if _, dup := out[k]; dup {
			return nil, fmt.Errorf("connect: %s: key %q given twice", env, k)
		}
		out[k] = v
	}
	return out, nil
}

type fixedClock struct{}

func (fixedClock) Now() time.Time { return time.Time{} }
