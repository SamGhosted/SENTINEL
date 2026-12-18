// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package connect

import (
	"bytes"
	"encoding/json"
	"regexp"
	"strings"
	"time"
)

// edrEvent is the neutral endpoint-agent format GHOST reads: most agents can
// export their telemetry and detections to it with a field mapping
// (docs/ghost/BLUE-CONNECTEURS.md). Vendor-specific formats are converted
// before, by the forwarder or a future dedicated adapter.
type edrEvent struct {
	ID        string `json:"id"`
	Timestamp string `json:"timestamp"`
	Hostname  string `json:"hostname"`
	Category  string `json:"category"` // process, file, network, auth, config, system
	Action    string `json:"action"`
	Outcome   string `json:"outcome"`
	User      string `json:"user"`
	Process   string `json:"process"`
	SrcIP     string `json:"src_ip"`
	DstIP     string `json:"dst_ip"`
	DstPort   int    `json:"dst_port"`
	Detection string `json:"detection"` // the agent's own detection name, if any
	Severity  string `json:"severity"`
	File      string `json:"file"`
	SHA256    string `json:"sha256"` // digest of File
	Domain    string `json:"domain"` // domain name resolved or contacted
	Message   string `json:"message"`
}

var (
	sha256RE = regexp.MustCompile(`^[0-9A-Fa-f]{64}$`)
	domainRE = regexp.MustCompile(`^[A-Za-z0-9_]([A-Za-z0-9_.-]{0,251}[A-Za-z0-9_])?\.?$`)
)

var edrKinds = map[string]string{
	"process": "process", "file": "file", "network": "network", "auth": "auth", "authentication": "auth",
	"config": "config", "registry": "config", "system": "system",
}

// adaptEDR maps one endpoint-agent event. The agent's own detection, if
// any, is kept as attributes: GHOST's rules decide what becomes an alert.
func adaptEDR(raw []byte, c Context) ([]byte, bool) {
	var r edrEvent
	if err := json.NewDecoder(bytes.NewReader(raw)).Decode(&r); err != nil || r.Hostname == "" || r.Action == "" {
		return nil, false
	}
	t := c.Now
	if r.Timestamp != "" {
		v, err := time.Parse(time.RFC3339Nano, r.Timestamp)
		if err != nil {
			return nil, false
		}
		t = v
	}
	kind, ok := edrKinds[strings.ToLower(r.Category)]
	if !ok {
		kind = "other"
	}
	outcome := strings.ToLower(r.Outcome)
	if outcome != "success" && outcome != "failure" {
		outcome = "unknown"
	}
	e := v1{Time: stamp(t), Kind: kind, Action: token(r.Action), Outcome: outcome, Host: strings.ToLower(r.Hostname),
		User: field(r.User), Process: field(r.Process), SrcIP: r.SrcIP, DstIP: r.DstIP, DstPort: port(r.DstPort),
		Message: message(r.Message), Attrs: map[string]string{}}
	if r.Detection != "" {
		e.Attrs["edr_detection"] = field(r.Detection)
		e.Attrs["edr_severity"] = token(r.Severity)
	}
	if r.File != "" {
		e.Attrs["file"] = field(r.File)
	}
	if sha256RE.MatchString(r.SHA256) {
		e.Attrs["sha256"] = strings.ToLower(r.SHA256)
	}
	if domainRE.MatchString(r.Domain) {
		e.Attrs["domain"] = strings.TrimSuffix(strings.ToLower(r.Domain), ".")
	}
	if len(r.ID) <= 120 && r.ID != "" && !strings.ContainsAny(r.ID, " \t\n") {
		e.ID = "edr-" + r.ID
	}
	for k, v := range e.Attrs {
		if v == "" {
			delete(e.Attrs, k)
		}
	}
	return e.marshal()
}
