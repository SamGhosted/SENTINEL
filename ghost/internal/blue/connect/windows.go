// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package connect

import (
	"bytes"
	"encoding/json"
	"strconv"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/winevt"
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
	// One conversion for every way a Windows event reaches GHOST (A9):
	// forwarded here, or read natively by the GHOST agent.
	r, ok := winevt.ToV1(winevt.Event{ID: id.String(), Channel: channel, Computer: host, Time: t, Data: data}, c.Now)
	if !ok {
		return nil, false
	}
	e := v1{ID: r.ID, Time: r.Time, Kind: r.Kind, Action: r.Action, Outcome: r.Outcome, Host: r.Host, User: r.User,
		Process: r.Process, SrcIP: r.SrcIP, SrcPort: r.SrcPort, Message: r.Message, Attrs: r.Attrs}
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
