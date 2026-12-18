// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package winevt turns a Windows event into a GHOST v1 record. It is shared
// by the GHOST Blue connector (events forwarded by Winlogbeat or NXLog) and
// by the Windows agent (events read natively with the Event Log API, A9):
// the same event gives the same record whichever way it came, so the same
// detection rules apply.
//
// It has no Windows dependency: it reads the XML that EvtRender produces,
// and the fields Winlogbeat and NXLog send.
package winevt

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"io"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Event is a Windows event, whatever its source.
type Event struct {
	ID       string            // event ID ("4625")
	Channel  string            // "Security", "System", ...
	Provider string            // provider name
	Computer string            // computer name as recorded
	RecordID uint64            // record number in its channel (0 if unknown)
	Time     time.Time         // zero if unknown
	Data     map[string]string // EventData (Name -> value) or UserData leaves
}

// Record is the GHOST v1 record (JSON field names of the format).
type Record struct {
	ID      string            `json:"id,omitempty"`
	Time    string            `json:"time"`
	Kind    string            `json:"kind"`
	Action  string            `json:"action"`
	Outcome string            `json:"outcome,omitempty"`
	Host    string            `json:"host"`
	User    string            `json:"user,omitempty"`
	Process string            `json:"process,omitempty"`
	SrcIP   string            `json:"src_ip,omitempty"`
	SrcPort *int              `json:"src_port,omitempty"`
	Message string            `json:"message,omitempty"`
	Attrs   map[string]string `json:"attrs,omitempty"`
}

// Channels and event IDs the agent subscribes to (A9). The conversion
// handles any event: an ID outside this list becomes a generic one.
var Subscribed = map[string][]int{
	"Security": {4624, 4625, 4634, 4648, 4672, 4688, 4698, 4719, 4720, 4722, 4725, 4728, 4732, 4740, 4756, 1102},
	"System":   {7045},
	"Microsoft-Windows-PowerShell/Operational":       {4104},
	"Microsoft-Windows-Windows Defender/Operational": {1116, 1117},
}

// Query returns the XPath query of channel's subscribed events.
func Query(channel string) string {
	ids := Subscribed[channel]
	parts := make([]string, 0, len(ids))
	for _, id := range ids {
		parts = append(parts, "EventID="+strconv.Itoa(id))
	}
	return "*[System[(" + strings.Join(parts, " or ") + ")]]"
}

// ParseXML reads an event rendered by EvtRender (EvtRenderEventXml).
func ParseXML(raw []byte) (Event, error) {
	e := Event{Data: map[string]string{}}
	dec := xml.NewDecoder(bytes.NewReader(raw))
	var path []string
	var dataName string
	var text strings.Builder
	inUserData := false
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return Event{}, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			path = append(path, t.Name.Local)
			text.Reset()
			switch {
			case len(path) == 3 && path[1] == "System" && t.Name.Local == "Provider":
				e.Provider = attr(t, "Name")
			case len(path) == 3 && path[1] == "System" && t.Name.Local == "TimeCreated":
				if ts, err := time.Parse(time.RFC3339Nano, attr(t, "SystemTime")); err == nil {
					e.Time = ts.UTC()
				}
			case t.Name.Local == "Data" && len(path) == 3 && path[1] == "EventData":
				dataName = attr(t, "Name")
			case len(path) == 2 && t.Name.Local == "UserData":
				inUserData = true
			}
		case xml.CharData:
			if text.Len() < 64<<10 {
				text.Write(t)
			}
		case xml.EndElement:
			v := strings.TrimSpace(text.String())
			switch {
			case len(path) == 3 && path[1] == "System":
				switch t.Name.Local {
				case "EventID":
					e.ID = v
				case "Channel":
					e.Channel = v
				case "Computer":
					e.Computer = v
				case "EventRecordID":
					e.RecordID, _ = strconv.ParseUint(v, 10, 64)
				}
			case t.Name.Local == "Data" && len(path) == 3 && path[1] == "EventData":
				if dataName != "" {
					e.Data[dataName] = v
				}
				dataName = ""
			case inUserData && len(path) >= 4:
				// UserData: <UserData><LogFileCleared><SubjectUserName>…
				e.Data[t.Name.Local] = v
			}
			if len(path) == 2 && t.Name.Local == "UserData" {
				inUserData = false
			}
			path = path[:len(path)-1]
			text.Reset()
		}
	}
	if e.ID == "" || e.Computer == "" {
		return Event{}, errors.New("winevt: event without ID or computer")
	}
	return e, nil
}

func attr(t xml.StartElement, name string) string {
	for _, a := range t.Attr {
		if a.Name.Local == name {
			return a.Value
		}
	}
	return ""
}

// StableID identifies an event for deduplication: the same record of the
// same channel on the same computer always gets the same identifier, even
// if the agent reads it twice (restart before its bookmark was saved).
// Empty when the record number is unknown.
func StableID(e Event) string {
	if e.RecordID == 0 {
		return ""
	}
	h := sha256.Sum256([]byte(strings.ToLower(e.Computer) + "\x00" + e.Channel + "\x00" + strconv.FormatUint(e.RecordID, 10)))
	return "we-" + hex.EncodeToString(h[:12])
}

// field bounds a value from the event (attacker-influenced: a user name or a
// command line can be anything): invalid UTF-8 and control or bidirectional
// override characters empty it, as in the GHOST Blue adapters; at most 256
// bytes are kept.
func field(s string) string {
	s = strings.TrimSpace(s)
	if !utf8.ValidString(s) {
		return ""
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) || r == 0x200e || r == 0x200f || r == 0x061c {
			return ""
		}
	}
	for len(s) > 256 {
		_, size := utf8.DecodeLastRuneInString(s)
		s = s[:len(s)-size]
	}
	return s
}

// ToV1 converts e. now is used when the event has no time.
func ToV1(e Event, now time.Time) (Record, bool) {
	if e.ID == "" || field(e.Computer) == "" {
		return Record{}, false
	}
	t := e.Time
	if t.IsZero() {
		t = now
	}
	data := e.Data
	if data == nil {
		data = map[string]string{}
	}
	r := Record{ID: StableID(e), Time: t.UTC().Format(time.RFC3339Nano), Host: field(strings.ToLower(e.Computer)),
		Attrs: map[string]string{"event_id": field(e.ID), "channel": field(e.Channel)}}
	addr := func() {
		if ip := data["IpAddress"]; ip != "" && ip != "-" && ip != "::1" && ip != "127.0.0.1" {
			r.SrcIP = ip
			if p, err := strconv.Atoi(data["IpPort"]); err == nil && p >= 0 && p <= 65535 {
				r.SrcPort = &p
			}
		}
	}
	switch e.ID {
	case "4624":
		r.Kind, r.Action, r.Outcome, r.User = "auth", "login", "success", field(data["TargetUserName"])
		r.Attrs["logon_type"] = field(data["LogonType"])
		addr()
	case "4625":
		r.Kind, r.Action, r.Outcome, r.User = "auth", "login", "failure", field(data["TargetUserName"])
		r.Attrs["logon_type"], r.Attrs["status"] = field(data["LogonType"]), field(data["SubStatus"])
		addr()
	case "4634":
		r.Kind, r.Action, r.Outcome, r.User = "auth", "logout", "success", field(data["TargetUserName"])
	case "4648":
		r.Kind, r.Action, r.Outcome, r.User = "auth", "login.explicit-credentials", "success", field(data["SubjectUserName"])
		r.Attrs["target_user"], r.Attrs["target_server"] = field(data["TargetUserName"]), field(data["TargetServerName"])
		addr()
	case "4672":
		r.Kind, r.Action, r.Outcome, r.User = "auth", "privilege.use", "success", field(data["SubjectUserName"])
	case "4720":
		r.Kind, r.Action, r.Outcome, r.User = "config", "account.create", "success", field(data["TargetUserName"])
		r.Attrs["by"] = field(data["SubjectUserName"])
	case "4722":
		r.Kind, r.Action, r.Outcome, r.User = "config", "account.enable", "success", field(data["TargetUserName"])
		r.Attrs["by"] = field(data["SubjectUserName"])
	case "4725":
		r.Kind, r.Action, r.Outcome, r.User = "config", "account.disable", "success", field(data["TargetUserName"])
		r.Attrs["by"] = field(data["SubjectUserName"])
	case "4740":
		r.Kind, r.Action, r.Outcome, r.User = "auth", "account.lockout", "failure", field(data["TargetUserName"])
		r.Attrs["caller"] = field(data["TargetDomainName"])
	case "4728", "4732", "4756":
		r.Kind, r.Action, r.Outcome, r.User = "config", "group.member.add", "success", field(data["MemberName"])
		r.Attrs["group"], r.Attrs["by"] = field(strings.ToLower(data["TargetGroupName"])), field(data["SubjectUserName"])
	case "1102":
		r.Kind, r.Action, r.Outcome, r.User = "config", "audit.log.cleared", "success", field(data["SubjectUserName"])
	case "4719":
		r.Kind, r.Action, r.Outcome, r.User = "config", "audit.policy.changed", "success", field(data["SubjectUserName"])
		if strings.Contains(strings.ToLower(data["AuditPolicyChanges"]), "removed") {
			r.Action = "audit.policy.disabled"
		}
	case "4688":
		r.Kind, r.Action, r.Outcome, r.User, r.Process = "process", "process.start", "success", field(data["SubjectUserName"]), field(data["NewProcessName"])
		r.Attrs["command_line"], r.Attrs["parent"] = field(data["CommandLine"]), field(data["ParentProcessName"])
	case "4698":
		r.Kind, r.Action, r.Outcome, r.User = "config", "scheduled-task.create", "success", field(data["SubjectUserName"])
		r.Attrs["task"] = field(data["TaskName"])
	case "7045":
		r.Kind, r.Action, r.Outcome = "system", "service.install", "success"
		r.Attrs["service"], r.Attrs["image"] = field(data["ServiceName"]), field(data["ImagePath"])
	case "4104":
		r.Kind, r.Action, r.Outcome = "process", "powershell.script-block", "success"
		// Only the beginning and a digest of the script: it can hold secrets.
		script := data["ScriptBlockText"]
		sum := sha256.Sum256([]byte(script))
		r.Attrs["script_sha256"] = hex.EncodeToString(sum[:])
		r.Attrs["script_start"] = field(firstLine(script, 120))
		r.Attrs["path"] = field(data["Path"])
	case "1116", "1117":
		r.Kind, r.Action = "file", "malware.detected"
		if e.ID == "1117" {
			r.Action = "malware.action"
		}
		r.Outcome = "success"
		r.Attrs["rule"], r.Attrs["path"] = field(data["Threat Name"]), field(firstPath(data["Path"]))
		r.Attrs["source"], r.Attrs["action"] = "defender", field(data["Action Name"])
		r.User = field(data["Detection User"])
	default:
		r.Kind, r.Action = "system", "windows.event"
	}
	for k, v := range r.Attrs {
		if v == "" {
			delete(r.Attrs, k)
		}
	}
	return r, true
}

func firstLine(s string, n int) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexAny(s, "\r\n"); i >= 0 {
		s = s[:i]
	}
	if len(s) > n {
		for n > 0 && !utf8.RuneStart(s[n]) {
			n--
		}
		s = s[:n]
	}
	return s
}

// firstPath keeps the first of Defender's "file:_C:\x;file:_C:\y" paths.
func firstPath(p string) string {
	p, _, _ = strings.Cut(p, ";")
	p = strings.TrimPrefix(p, "file:_")
	return p
}
