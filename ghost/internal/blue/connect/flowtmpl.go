// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package connect

import (
	"encoding/binary"
	"math"
	"net/netip"
	"strconv"
	"sync"
	"time"
)

// Template-based flow export (E4): NetFlow v9 (RFC 3954) and IPFIX
// (RFC 7011). The exporter first sends templates (which fields, in which
// order, of which length), then data records laid out by a template. The
// decoder keeps the templates per exporter and observation domain, bounded;
// a data record whose template is unknown (not received yet, or expired)
// is handed on as unreadable and counted, never guessed.

// Bounds of the template state. Datagrams come from allowed exporters
// only, but are still hostile input.
const (
	maxFlowDomains      = 1024             // exporter × observation domain pairs
	maxTemplatesPerDom  = 64               // templates per pair
	maxTemplateFields   = 64               // fields per template
	maxFlowRecordBytes  = 1024             // fixed length of one data record
	maxFlowsPerDatagram = 1000             // records produced from one datagram
	flowTemplateTTL     = 60 * time.Minute // exporters resend templates (every few minutes)
)

// Information elements GHOST reads (same numbers in v9 and IPFIX).
const (
	ieOctets      = 1
	iePackets     = 2
	ieProtocol    = 4
	ieTCPFlags    = 6
	ieSrcPort     = 7
	ieSrcIPv4     = 8
	ieDstPort     = 11
	ieDstIPv4     = 12
	ieLastUptime  = 21 // v9 LAST_SWITCHED, ms of exporter uptime
	ieFirstUptime = 22 // v9 FIRST_SWITCHED
	ieSrcIPv6     = 27
	ieDstIPv6     = 28
	ieOctetsTotal = 85
	iePktsTotal   = 86
	ieStartSec    = 150
	ieStartMilli  = 152
)

type flowField struct {
	id     uint16
	length int // -1: IPFIX variable length
	skip   bool
}

type flowTemplate struct {
	fields []flowField
	fixed  int // total length when no field is variable, else -1
	seen   time.Time
}

type flowDomain struct {
	templates map[uint16]*flowTemplate
	seen      time.Time
}

// FlowDecoder decodes NetFlow v5, NetFlow v9 and IPFIX datagrams. It is
// safe for concurrent use.
type FlowDecoder struct {
	mu      sync.Mutex
	domains map[string]*flowDomain
	// noTemplate counts data sets refused for an unknown template;
	// evicted the domains forgotten to make room.
	noTemplate, evicted uint64
}

// NewFlowDecoder returns an empty decoder.
func NewFlowDecoder() *FlowDecoder { return &FlowDecoder{domains: map[string]*flowDomain{}} }

// Counts returns the data sets refused for an unknown template and the
// template states evicted.
func (d *FlowDecoder) Counts() (noTemplate, evicted uint64) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.noTemplate, d.evicted
}

// Decode maps a datagram to v1 records (one per flow). A record the
// collector must refuse (malformed datagram, unknown template) is a JSON
// string, like any unreadable native record.
func (d *FlowDecoder) Decode(dgram []byte, c Context) [][]byte {
	if len(dgram) < 2 {
		return [][]byte{[]byte(`"malformed flow datagram"`)}
	}
	switch binary.BigEndian.Uint16(dgram[0:2]) {
	case 5:
		return AdaptNetFlow5(dgram, c)
	case 9:
		return d.decodeV9(dgram, c)
	case 10:
		return d.decodeIPFIX(dgram, c)
	}
	return [][]byte{[]byte(`"unknown flow export version"`)}
}

// domain returns the template state of an exporter's observation domain,
// creating it when there is room (the least recently seen goes first).
func (d *FlowDecoder) domain(key string, now time.Time) *flowDomain {
	if dom, ok := d.domains[key]; ok {
		dom.seen = now
		return dom
	}
	if len(d.domains) >= maxFlowDomains {
		var oldK string
		var old time.Time
		for k, dom := range d.domains {
			if old.IsZero() || dom.seen.Before(old) {
				oldK, old = k, dom.seen
			}
		}
		delete(d.domains, oldK)
		d.evicted++
	}
	dom := &flowDomain{templates: map[uint16]*flowTemplate{}, seen: now}
	d.domains[key] = dom
	return dom
}

func (dom *flowDomain) put(id uint16, t *flowTemplate) {
	if _, ok := dom.templates[id]; !ok && len(dom.templates) >= maxTemplatesPerDom {
		return // the exporter declares too many: the extra ones stay unknown
	}
	dom.templates[id] = t
}

func (dom *flowDomain) get(id uint16, now time.Time) *flowTemplate {
	t, ok := dom.templates[id]
	if !ok || now.Sub(t.seen) > flowTemplateTTL {
		return nil
	}
	return t
}

// NetFlow v9 header: version, count, sysUptime, unixSecs, sequence, sourceID.
const v9Header = 20

func (d *FlowDecoder) decodeV9(dgram []byte, c Context) [][]byte {
	if len(dgram) < v9Header {
		return [][]byte{[]byte(`"malformed netflow v9 datagram"`)}
	}
	uptime := binary.BigEndian.Uint32(dgram[4:8])
	export := time.Unix(int64(binary.BigEndian.Uint32(dgram[8:12])), 0).UTC()
	domainID := binary.BigEndian.Uint32(dgram[16:20])
	clock := flowClock{export: export, uptime: uptime, v9: true}
	return d.sets(dgram[v9Header:], c, "v9|"+c.Sender+"|"+strconv.FormatUint(uint64(domainID), 10), clock, 0, 1, false)
}

// IPFIX header: version, length, exportTime, sequence, observationDomainID.
const ipfixHeader = 16

func (d *FlowDecoder) decodeIPFIX(dgram []byte, c Context) [][]byte {
	if len(dgram) < ipfixHeader || int(binary.BigEndian.Uint16(dgram[2:4])) != len(dgram) {
		return [][]byte{[]byte(`"malformed ipfix message"`)}
	}
	export := time.Unix(int64(binary.BigEndian.Uint32(dgram[4:8])), 0).UTC()
	domainID := binary.BigEndian.Uint32(dgram[12:16])
	clock := flowClock{export: export}
	return d.sets(dgram[ipfixHeader:], c, "ipfix|"+c.Sender+"|"+strconv.FormatUint(uint64(domainID), 10), clock, 2, 3, true)
}

// sets walks the flow sets of a v9 or IPFIX datagram. tmplID and optID are
// the set identifiers of templates and option templates (0 and 1 in v9,
// 2 and 3 in IPFIX); identifiers from 256 are data sets.
func (d *FlowDecoder) sets(b []byte, c Context, key string, clock flowClock, tmplID, optID uint16, ipfix bool) [][]byte {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := c.Now
	dom := d.domain(key, now)
	var out [][]byte
	bad := func(what string) [][]byte { return append(out, []byte(strconv.Quote(what))) }
	for len(b) > 0 {
		if len(b) < 4 {
			return bad("truncated flow set")
		}
		id := binary.BigEndian.Uint16(b[0:2])
		n := int(binary.BigEndian.Uint16(b[2:4]))
		if n < 4 || n > len(b) {
			return bad("malformed flow set length")
		}
		body := b[4:n]
		b = b[n:]
		switch {
		case id == tmplID:
			if !parseTemplates(body, dom, now, ipfix) {
				return bad("malformed flow template")
			}
		case id == optID:
			// Option templates describe the exporter itself: not flows.
		case id >= 256:
			t := dom.get(id, now)
			if t == nil {
				d.noTemplate++
				out = append(out, []byte(`"flow data without a known template"`))
				continue
			}
			recs, ok := decodeData(body, t, clock, c, maxFlowsPerDatagram-len(out))
			out = append(out, recs...)
			if !ok {
				return bad("malformed flow data record")
			}
		default:
			return bad("unknown flow set identifier")
		}
		if len(out) >= maxFlowsPerDatagram {
			break
		}
	}
	return out
}

// parseTemplates reads the template records of one set. A template with no
// field withdraws it (IPFIX template withdrawal).
func parseTemplates(b []byte, dom *flowDomain, now time.Time, ipfix bool) bool {
	for len(b) >= 4 {
		id := binary.BigEndian.Uint16(b[0:2])
		count := int(binary.BigEndian.Uint16(b[2:4]))
		b = b[4:]
		if id == 0 && count == 0 {
			return true // padding
		}
		if id < 256 {
			return false
		}
		if count == 0 {
			delete(dom.templates, id)
			continue
		}
		if count > maxTemplateFields {
			return false
		}
		t := &flowTemplate{seen: now}
		total := 0
		for i := 0; i < count; i++ {
			if len(b) < 4 {
				return false
			}
			ie := binary.BigEndian.Uint16(b[0:2])
			ln := int(binary.BigEndian.Uint16(b[2:4]))
			b = b[4:]
			f := flowField{id: ie, length: ln}
			if ipfix && ie&0x8000 != 0 {
				// Enterprise-specific element: its number follows; GHOST
				// reads none of them.
				if len(b) < 4 {
					return false
				}
				b = b[4:]
				f.skip = true
			}
			if ipfix && ln == 0xffff {
				f.length, total = -1, -1
			} else if ln == 0 {
				return false
			} else if total >= 0 {
				total += ln
			}
			t.fields = append(t.fields, f)
		}
		if total > maxFlowRecordBytes {
			return false
		}
		t.fixed = total
		dom.put(id, t)
	}
	// What is left is padding (fewer than 4 bytes).
	return true
}

// flowClock converts the times of a record.
type flowClock struct {
	export time.Time
	uptime uint32 // v9: exporter uptime (ms) at export
	v9     bool
}

// decodeData reads the data records of one set laid out by t. The trailing
// padding (shorter than a record) is ignored.
func decodeData(b []byte, t *flowTemplate, clock flowClock, c Context, room int) ([][]byte, bool) {
	var out [][]byte
	for len(out) < room {
		if t.fixed > 0 && len(b) < t.fixed {
			return out, true // padding
		}
		if len(b) == 0 {
			return out, true
		}
		var f flowRecord
		used, ok := f.read(b, t)
		if !ok {
			if t.fixed < 0 && len(b) < 4 {
				return out, true // padding after variable-length records
			}
			return out, false
		}
		b = b[used:]
		out = append(out, f.v1(clock, c))
	}
	return out, true
}

// flowRecord is what GHOST keeps of one flow.
type flowRecord struct {
	src, dst          netip.Addr
	sport, dport      int
	proto, flags      int
	hasFlags          bool
	octets, packets   uint64
	firstUp           uint32
	hasFirstUp        bool
	startMs, startSec uint64
}

func (f *flowRecord) read(b []byte, t *flowTemplate) (int, bool) {
	off := 0
	for _, fl := range t.fields {
		ln := fl.length
		if ln < 0 {
			if off >= len(b) {
				return 0, false
			}
			ln = int(b[off])
			off++
			if ln == 255 {
				if off+2 > len(b) {
					return 0, false
				}
				ln = int(binary.BigEndian.Uint16(b[off : off+2]))
				off += 2
			}
		}
		if off+ln > len(b) {
			return 0, false
		}
		v := b[off : off+ln]
		off += ln
		if fl.skip {
			continue
		}
		switch fl.id {
		case ieSrcIPv4:
			if ln == 4 {
				f.src = netip.AddrFrom4([4]byte(v))
			}
		case ieDstIPv4:
			if ln == 4 {
				f.dst = netip.AddrFrom4([4]byte(v))
			}
		case ieSrcIPv6:
			if ln == 16 {
				f.src = netip.AddrFrom16([16]byte(v)).Unmap()
			}
		case ieDstIPv6:
			if ln == 16 {
				f.dst = netip.AddrFrom16([16]byte(v)).Unmap()
			}
		case ieSrcPort:
			f.sport = bounded(v, 65535)
		case ieDstPort:
			f.dport = bounded(v, 65535)
		case ieProtocol:
			f.proto = bounded(v, 255)
		case ieTCPFlags:
			f.flags, f.hasFlags = bounded(v, 0xffff), true
		case ieOctets, ieOctetsTotal:
			f.octets = uintOf(v)
		case iePackets, iePktsTotal:
			f.packets = uintOf(v)
		case ieFirstUptime:
			if x := uintOf(v); x <= math.MaxUint32 {
				f.firstUp, f.hasFirstUp = uint32(x), true
			}
		case ieStartMilli:
			f.startMs = uintOf(v)
		case ieStartSec:
			f.startSec = uintOf(v)
		}
	}
	return off, off > 0
}

// uintOf reads a big-endian unsigned integer of up to 8 bytes (reduced-size
// encoding, RFC 7011 §6.2); longer values keep their last 8 bytes.
func uintOf(v []byte) uint64 {
	if len(v) > 8 {
		v = v[len(v)-8:]
	}
	var x uint64
	for _, c := range v {
		x = x<<8 | uint64(c)
	}
	return x
}

// bounded reads an integer element that must not exceed max; a larger
// value (a malformed record) reads as 0, i.e. absent.
func bounded(v []byte, max uint64) int {
	x := uintOf(v)
	if x > max {
		return 0
	}
	return int(x) // #nosec G115 -- x <= max <= 65535
}

// Flow times are bounded: a record claiming a start far from the export is
// stamped with the export time (the collector bounds times around its own
// clock anyway).
const maxFlowAge = 24 * time.Hour

func (f *flowRecord) v1(clock flowClock, c Context) []byte {
	if !f.src.IsValid() || !f.dst.IsValid() {
		return []byte(`"flow record without addresses"`)
	}
	t := clock.export
	switch {
	case f.startMs > 0:
		t = time.UnixMilli(int64(min(f.startMs, 1<<53))).UTC()
	case f.startSec > 0:
		t = time.Unix(int64(min(f.startSec, 1<<40)), 0).UTC()
	case clock.v9 && f.hasFirstUp && f.firstUp <= clock.uptime:
		t = clock.export.Add(-time.Duration(clock.uptime-f.firstUp) * time.Millisecond)
	}
	if d := clock.export.Sub(t); d < -maxFlowAge || d > maxFlowAge {
		t = clock.export
	}
	return flowV1(t, c, f.src, f.dst, f.sport, f.dport, f.proto, f.flags, f.hasFlags, f.octets, f.packets, nil)
}

// flowV1 builds the v1 record of a flow. The host is the exporter (the
// router, firewall or sensor), an asset of the mandate.
func flowV1(t time.Time, c Context, src, dst netip.Addr, sp, dp, proto, flags int, hasFlags bool, octets, packets uint64, extra map[string]string) []byte {
	host := c.Host
	if host == "" {
		host = c.Sender
	}
	outcome := "unknown"
	if proto == 6 && hasFlags { // TCP: a SYN without ACK means no established session
		outcome = "failure"
		if flags&0x10 != 0 {
			outcome = "success"
		}
	}
	attrs := map[string]string{"proto": "unknown"}
	if proto >= 0 && proto <= 255 {
		attrs["proto"] = protoName(byte(proto))
	}
	if octets > 0 {
		attrs["bytes"] = strconv.FormatUint(octets, 10)
	}
	if packets > 0 {
		attrs["packets"] = strconv.FormatUint(packets, 10)
	}
	for k, v := range extra {
		attrs[k] = v
	}
	e := v1{Time: stamp(t), Kind: "network", Action: "conn.open", Outcome: outcome, Host: host,
		SrcIP: src.String(), SrcPort: port(sp), DstIP: dst.String(), DstPort: port(dp), Attrs: attrs}
	b, ok := e.marshal()
	if !ok {
		return []byte(`"unusable flow record"`)
	}
	return b
}
