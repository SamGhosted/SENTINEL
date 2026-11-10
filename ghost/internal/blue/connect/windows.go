package connect

import (
	"bytes"
	"encoding/json"
	"strconv"
	"strings"
	"time"
)

// winEvent is the subset GHOST reads from a Windows event exported as JSON,
// in the Winlogbeat (ECS) form or the flat NXLog form.
type winEvent struct {
	// Winlogbeat
	Timestamp string `json:"@timestamp"`
	Winlog    struct {
		Channel      string            `json:"channel"`
		EventID      json.Number       `json:"event_id"`
		ComputerName string            `json:"computer_name"`
		EventData    map[string]string `json:"event_data"`
	} `json:"winlog"`
	// NXLog
	EventTime string      `json:"EventTime"`
	Hostname  string      `json:"Hostname"`
	Channel   string      `json:"Channel"`
	EventID   json.Number `json:"EventID"`
	// NXLog puts the event data at the top level.
	TargetUserName  string `json:"TargetUserName"`
	SubjectUserName string `json:"SubjectUserName"`
	IPAddress       string `json:"IpAddress"`
	IPPort          string `json:"IpPort"`
	TargetGroupName string `json:"TargetGroupName"`
	MemberName      string `json:"MemberName"`
	NewProcessName  string `json:"NewProcessName"`
	ServiceName     string `json:"ServiceName"`
	AuditPolicy     string `json:"AuditPolicyChanges"`
}

// adaptWindows maps the security events GHOST's rules use: logons (4624,
// 4625), account creation (4720), membership of security groups (4728,
// 4732, 4756), audit log cleared (1102) or audit policy removed (4719 with
// "removed"), process creation (4688), service installation (7045). Any
// other event is kept as a generic system event.
func adaptWindows(raw []byte, c Context) ([]byte, bool) {
	var w winEvent
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&w); err != nil {
		return nil, false
	}
	id, host, ts, channel := w.Winlog.EventID, w.Winlog.ComputerName, w.Timestamp, w.Winlog.Channel
	data := w.Winlog.EventData
	if id == "" {
		id, host, ts, channel = w.EventID, w.Hostname, w.EventTime, w.Channel
		data = map[string]string{
			"TargetUserName": w.TargetUserName, "SubjectUserName": w.SubjectUserName, "IpAddress": w.IPAddress,
			"IpPort": w.IPPort, "TargetGroupName": w.TargetGroupName, "MemberName": w.MemberName,
			"NewProcessName": w.NewProcessName, "ServiceName": w.ServiceName, "AuditPolicyChanges": w.AuditPolicy,
		}
	}
	if id == "" || host == "" {
		return nil, false
	}
	t := c.Now
	if ts != "" {
		v, err := parseWinTime(ts)
		if err != nil {
			return nil, false
		}
		t = v
	}
	e := v1{Time: stamp(t), Host: strings.ToLower(host), Attrs: map[string]string{"event_id": field(id.String()), "channel": field(channel)}}
	addr := func() {
		if ip := data["IpAddress"]; ip != "" && ip != "-" && ip != "::1" && ip != "127.0.0.1" {
			e.SrcIP = ip
			if p, err := strconv.Atoi(data["IpPort"]); err == nil {
				e.SrcPort = port(p)
			}
		}
	}
	switch id.String() {
	case "4624":
		e.Kind, e.Action, e.Outcome, e.User = "auth", "login", "success", field(data["TargetUserName"])
		addr()
	case "4625":
		e.Kind, e.Action, e.Outcome, e.User = "auth", "login", "failure", field(data["TargetUserName"])
		addr()
	case "4720":
		e.Kind, e.Action, e.Outcome, e.User = "config", "account.create", "success", field(data["TargetUserName"])
		e.Attrs["by"] = field(data["SubjectUserName"])
	case "4728", "4732", "4756":
		e.Kind, e.Action, e.Outcome, e.User = "config", "group.member.add", "success", field(data["MemberName"])
		e.Attrs["group"], e.Attrs["by"] = field(strings.ToLower(data["TargetGroupName"])), field(data["SubjectUserName"])
	case "1102":
		e.Kind, e.Action, e.Outcome, e.User = "config", "audit.log.cleared", "success", field(data["SubjectUserName"])
	case "4719":
		e.Kind, e.Action, e.Outcome, e.User = "config", "audit.policy.changed", "success", field(data["SubjectUserName"])
		if strings.Contains(strings.ToLower(data["AuditPolicyChanges"]), "removed") {
			e.Action = "audit.policy.disabled"
		}
	case "4688":
		e.Kind, e.Action, e.Outcome, e.User, e.Process = "process", "process.start", "success", field(data["SubjectUserName"]), field(data["NewProcessName"])
	case "7045":
		e.Kind, e.Action, e.Outcome = "system", "service.install", "success"
		e.Attrs["service"] = field(data["ServiceName"])
	default:
		e.Kind, e.Action = "system", "windows.event"
	}
	for k, v := range e.Attrs {
		if v == "" {
			delete(e.Attrs, k)
		}
	}
	return e.marshal()
}

func parseWinTime(s string) (time.Time, error) {
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02 15:04:05", "2006-01-02T15:04:05"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), nil
		}
	}
	return time.Time{}, strconv.ErrSyntax
}
