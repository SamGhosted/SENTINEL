// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package connect

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"math"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// zeekConn is the subset GHOST reads from a Zeek conn.log JSON line.
type zeekConn struct {
	TS        json.Number `json:"ts"`
	UID       string      `json:"uid"`
	OrigH     string      `json:"id.orig_h"`
	OrigP     json.Number `json:"id.orig_p"`
	RespH     string      `json:"id.resp_h"`
	RespP     json.Number `json:"id.resp_p"`
	Proto     string      `json:"proto"`
	Service   string      `json:"service"`
	ConnState string      `json:"conn_state"`
	OrigBytes json.Number `json:"orig_bytes"` // sent by the originator (E4: volume)
	RespBytes json.Number `json:"resp_bytes"`
}

// adaptZeek maps a connection record. Flows carry no monitored host: the
// configured host (the network sensor, an asset of the mandate) is used.
func adaptZeek(raw []byte, c Context) ([]byte, bool) {
	var z zeekConn
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&z); err != nil || z.OrigH == "" || z.RespH == "" || c.Host == "" {
		return nil, false
	}
	ts, err := z.TS.Float64()
	if err != nil || ts < 0 || ts > math.MaxInt32*4 {
		return nil, false
	}
	sec, frac := math.Modf(ts)
	t := time.Unix(int64(sec), int64(frac*1e9)).UTC()
	op, _ := z.OrigP.Int64()
	rp, _ := z.RespP.Int64()
	outcome := "unknown"
	switch z.ConnState {
	case "SF", "S1", "S2", "S3", "RSTO", "RSTR":
		outcome = "success"
	case "REJ", "S0", "RSTOS0", "RSTRH", "SH", "SHR", "OTH":
		outcome = "failure"
	}
	e := v1{Time: stamp(t), Kind: "network", Action: "conn.open", Outcome: outcome, Host: c.Host,
		SrcIP: z.OrigH, SrcPort: port(int(op)), DstIP: z.RespH, DstPort: port(int(rp)),
		Attrs: map[string]string{"proto": token(z.Proto), "state": token(z.ConnState)}}
	if z.Service != "" {
		e.Attrs["service"] = token(z.Service)
	}
	if n, err := strconv.ParseUint(string(z.OrigBytes), 10, 64); err == nil && n > 0 {
		e.Attrs["bytes"] = strconv.FormatUint(n, 10)
	}
	if n, err := strconv.ParseUint(string(z.RespBytes), 10, 64); err == nil && n > 0 {
		e.Attrs["bytes_back"] = strconv.FormatUint(n, 10)
	}
	if len(z.UID) <= 128 && !strings.ContainsAny(z.UID, " \t\n") && z.UID != "" {
		e.ID = "zeek-" + z.UID
	}
	return e.marshal()
}

// NetFlow v5: a 24-byte header followed by up to 30 records of 48 bytes.
const (
	nf5Header = 24
	nf5Record = 48
	nf5Max    = 30
)

// AdaptNetFlow5 maps a NetFlow v5 datagram to one v1 record per flow. The
// host is the exporter (the router or firewall sending the flows), which
// must be an asset of the mandate. A malformed datagram yields one record
// the collector refuses (counted).
func AdaptNetFlow5(dgram []byte, c Context) [][]byte {
	bad := func() [][]byte { return [][]byte{[]byte(`"malformed netflow v5 datagram"`)} }
	if len(dgram) < nf5Header || binary.BigEndian.Uint16(dgram[0:2]) != 5 {
		return bad()
	}
	count := int(binary.BigEndian.Uint16(dgram[2:4]))
	if count < 1 || count > nf5Max || len(dgram) != nf5Header+count*nf5Record {
		return bad()
	}
	uptime := binary.BigEndian.Uint32(dgram[4:8])
	secs := binary.BigEndian.Uint32(dgram[8:12])
	nsecs := binary.BigEndian.Uint32(dgram[12:16])
	export := time.Unix(int64(secs), int64(nsecs)).UTC()
	out := make([][]byte, 0, count)
	for i := 0; i < count; i++ {
		r := dgram[nf5Header+i*nf5Record : nf5Header+(i+1)*nf5Record]
		src := netip.AddrFrom4([4]byte(r[0:4]))
		dst := netip.AddrFrom4([4]byte(r[4:8]))
		packets := uint64(binary.BigEndian.Uint32(r[16:20]))
		octets := uint64(binary.BigEndian.Uint32(r[20:24]))
		first := binary.BigEndian.Uint32(r[24:28])
		sp := int(binary.BigEndian.Uint16(r[32:34]))
		dp := int(binary.BigEndian.Uint16(r[34:36]))
		flags, proto := r[37], r[38]
		// Flow start time: export time minus (uptime - first), in ms.
		t := export
		if first <= uptime {
			t = export.Add(-time.Duration(uptime-first) * time.Millisecond)
		}
		out = append(out, flowV1(t, c, src, dst, sp, dp, int(proto), int(flags), true, octets, packets, nil))
	}
	return out
}

func protoName(p byte) string {
	switch p {
	case 1:
		return "icmp"
	case 6:
		return "tcp"
	case 17:
		return "udp"
	}
	return "ip-" + strconv.Itoa(int(p))
}
