package connect

import (
	"bytes"
	"encoding/json"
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
	Message   string `json:"message"`
}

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
