// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package connect

import (
	"encoding/binary"
	"net"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
)

// Builders of synthetic export datagrams (RFC 3954, RFC 7011, sFlow v5).

func be16(v int) []byte { return binary.BigEndian.AppendUint16(nil, uint16(v)) }
func be32(v int) []byte { return binary.BigEndian.AppendUint32(nil, uint32(v)) }

func cat(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

// set wraps a body in a flow set header (id, length).
func set(id int, body []byte) []byte { return cat(be16(id), be16(4+len(body)), body) }

// v9 template 256: src v4, dst v4, sport, dport, proto, flags, octets(4), packets(4), first(4).
func v9Template() []byte {
	f := func(id, ln int) []byte { return cat(be16(id), be16(ln)) }
	return set(0, cat(be16(256), be16(9), f(ieSrcIPv4, 4), f(ieDstIPv4, 4), f(ieSrcPort, 2), f(ieDstPort, 2),
		f(ieProtocol, 1), f(ieTCPFlags, 1), f(ieOctets, 4), f(iePackets, 4), f(ieFirstUptime, 4)))
}

func v9Record(src, dst [4]byte, sp, dp, proto, flags, octets, packets, first int) []byte {
	return cat(src[:], dst[:], be16(sp), be16(dp), []byte{byte(proto), byte(flags)}, be32(octets), be32(packets), be32(first))
}

func v9(domain int, sets ...[]byte) []byte {
	// uptime 100 s, export time t0
	return cat(be16(9), be16(len(sets)), be32(100_000), be32(int(t0.Unix())), be32(1), be32(domain), cat(sets...))
}

func ipfix(domain int, sets ...[]byte) []byte {
	body := cat(sets...)
	return cat(be16(10), be16(ipfixHeader+len(body)), be32(int(t0.Unix())), be32(1), be32(domain), body)
}

func decodeRec(t *testing.T, rec []byte) monitor.Event {
	t.Helper()
	e, err := monitor.Decode(rec, t0, lim)
	if err != nil {
		t.Fatalf("%s: %v", rec, err)
	}
	return e
}

func refusedRec(t *testing.T, rec []byte) {
	t.Helper()
	if _, err := monitor.Decode(rec, t0, lim); monitor.ReasonOf(err) != monitor.ReasonMalformed {
		t.Fatalf("%s not refused as malformed: %v", rec, err)
	}
}

func TestNetFlow9(t *testing.T) {
	d := NewFlowDecoder()
	c := Context{Now: t0, Sender: "192.0.2.1", Host: "router.acme.example"}
	src, dst := [4]byte{10, 0, 0, 5}, [4]byte{198, 51, 100, 7}
	// Data before its template: refused and counted, never guessed.
	early := d.Decode(v9(7, set(256, v9Record(src, dst, 40000, 443, 6, 0x18, 5000, 4, 99_000))), c)
	if len(early) != 1 {
		t.Fatalf("%d", len(early))
	}
	refusedRec(t, early[0])
	if n, _ := d.Counts(); n != 1 {
		t.Fatalf("no-template count %d", n)
	}
	// Template and two records (plus padding) in one datagram.
	data := cat(v9Record(src, dst, 40000, 443, 6, 0x18, 5000, 4, 99_000), v9Record(src, dst, 40001, 25, 6, 0x02, 60, 1, 100_000), []byte{0, 0})
	out := d.Decode(v9(7, v9Template(), set(256, data)), c)
	if len(out) != 2 {
		t.Fatalf("%d records", len(out))
	}
	e := decodeRec(t, out[0])
	if e.Host != "router.acme.example" || e.SrcIP.String() != "10.0.0.5" || e.DstPort != 443 || e.Outcome != monitor.OutcomeSuccess ||
		e.Attrs["bytes"] != "5000" || e.Attrs["packets"] != "4" || e.Attrs["proto"] != "tcp" || !e.Time.Equal(t0.Add(-time.Second)) {
		t.Fatalf("%+v", e)
	}
	if e := decodeRec(t, out[1]); e.Outcome != monitor.OutcomeFailure || e.DstPort != 25 {
		t.Fatalf("%+v", e)
	}
	// The template is kept per exporter and domain: another domain, or
	// another exporter, does not know it.
	refusedRec(t, d.Decode(v9(8, set(256, data[:len(data)-2])), c)[0])
	refusedRec(t, d.Decode(v9(7, set(256, data[:len(data)-2])), Context{Now: t0, Sender: "192.0.2.2"})[0])
	// Templates expire.
	if got := d.Decode(v9(7, set(256, data[:len(data)-2])), Context{Now: t0.Add(2 * flowTemplateTTL), Sender: "192.0.2.1"}); len(got) != 1 {
		t.Fatalf("%d", len(got))
	} else {
		refusedRec(t, got[0])
	}
}

func TestIPFIX(t *testing.T) {
	d := NewFlowDecoder()
	c := Context{Now: t0, Sender: "192.0.2.1"}
	f := func(id, ln int) []byte { return cat(be16(id), be16(ln)) }
	// Template 300: an enterprise element (skipped), a variable-length
	// element, IPv6 addresses, ports, protocol, 8-byte octet total and
	// the start in milliseconds.
	tmpl := set(2, cat(be16(300), be16(9),
		cat(be16(0x8000|100), be16(4), be32(9)), f(96, 0xffff),
		f(ieSrcIPv6, 16), f(ieDstIPv6, 16), f(ieSrcPort, 2), f(ieDstPort, 2), f(ieProtocol, 1), f(ieOctetsTotal, 8), f(ieStartMilli, 8)))
	src := net.ParseIP("2001:db8::5").To16()
	dst := net.ParseIP("2001:db8:ff::7").To16()
	start := t0.Add(-3 * time.Second).UnixMilli()
	rec := cat([]byte{1, 2, 3, 4}, []byte{3}, []byte("ssh"), src, dst, be16(50000), be16(22), []byte{6},
		binary.BigEndian.AppendUint64(nil, 1<<33), binary.BigEndian.AppendUint64(nil, uint64(start)))
	out := d.Decode(ipfix(1, tmpl, set(300, rec)), c)
	if len(out) != 1 {
		t.Fatalf("%d", len(out))
	}
	e := decodeRec(t, out[0])
	if e.Host != "192.0.2.1" || e.SrcIP.String() != "2001:db8::5" || e.DstPort != 22 || e.Attrs["bytes"] != "8589934592" ||
		e.Outcome != monitor.OutcomeUnknown || !e.Time.Equal(t0.Add(-3*time.Second)) {
		t.Fatalf("%+v", e)
	}
	// A wrong total length refuses the whole message.
	bad := ipfix(1, tmpl)
	bad[3]++
	refusedRec(t, d.Decode(bad, c)[0])
	// Withdrawal: a template record with no field forgets it.
	d.Decode(ipfix(1, set(2, cat(be16(300), be16(0)))), c)
	refusedRec(t, d.Decode(ipfix(1, set(300, rec)), c)[0])
}

func TestFlowTemplateBounds(t *testing.T) {
	d := NewFlowDecoder()
	c := Context{Now: t0, Sender: "192.0.2.1"}
	f := func(id, ln int) []byte { return cat(be16(id), be16(ln)) }
	// Too many fields, a zero length, a reserved template ID, a record
	// longer than the bound: the datagram is refused.
	many := cat(be16(256), be16(maxTemplateFields+1))
	for i := 0; i <= maxTemplateFields; i++ {
		many = append(many, f(ieOctets, 4)...)
	}
	for name, tmpl := range map[string][]byte{
		"fields":   many,
		"zero":     cat(be16(256), be16(1), f(ieOctets, 0)),
		"reserved": cat(be16(5), be16(1), f(ieOctets, 4)),
		"long":     cat(be16(256), be16(2), f(ieOctets, 1000), f(iePackets, 100)),
	} {
		if got := d.Decode(v9(1, set(0, tmpl)), c); len(got) != 1 {
			t.Fatalf("%s: %d", name, len(got))
		} else {
			refusedRec(t, got[0])
		}
	}
	// A datagram never yields more than the bound, however small the
	// records.
	d.Decode(v9(1, set(0, cat(be16(256), be16(1), f(ieProtocol, 1)))), c)
	if got := d.Decode(v9(1, set(256, make([]byte, 5000))), c); len(got) > maxFlowsPerDatagram {
		t.Fatalf("%d records", len(got))
	}
	// Exporter states are bounded: the least recently seen is forgotten.
	for i := 0; i < maxFlowDomains+10; i++ {
		d.Decode(v9(i+100, v9Template()), Context{Now: t0.Add(time.Duration(i) * time.Millisecond), Sender: "192.0.2.1"})
	}
	if _, ev := d.Counts(); ev == 0 || len(d.domains) > maxFlowDomains {
		t.Fatalf("evicted %d, kept %d", ev, len(d.domains))
	}
	// Unknown versions and short datagrams are refused.
	for _, b := range [][]byte{nil, {0}, {0, 7, 0, 0}, v9(1)[:10], {0, 10, 0, 5}} {
		got := d.Decode(b, c)
		if len(got) != 1 {
			t.Fatalf("%v: %d", b, len(got))
		}
		refusedRec(t, got[0])
	}
}

func TestNetFlow5CarriesVolume(t *testing.T) {
	r := nf5rec([4]byte{10, 0, 0, 5}, [4]byte{198, 51, 100, 7}, 40000, 443, 0x18, 6)
	binary.BigEndian.PutUint32(r[16:20], 12)
	binary.BigEndian.PutUint32(r[20:24], 9000)
	e := decodeRec(t, AdaptNetFlow5(nf5(r), Context{Now: t0, Sender: "192.0.2.1"})[0])
	if e.Attrs["bytes"] != "9000" || e.Attrs["packets"] != "12" {
		t.Fatalf("%+v", e.Attrs)
	}
}

// sflowDatagram builds an sFlow v5 datagram with one flow sample holding
// one raw packet header record.
func sflowDatagram(frame []byte, rate int, expanded bool) []byte {
	hdr := cat(be32(sflowEthernet), be32(len(frame)+100), be32(4), be32(len(frame)), frame)
	for len(hdr)%4 != 0 {
		hdr = append(hdr, 0)
	}
	record := cat(be32(sflowRawHeader), be32(len(hdr)), hdr)
	var sample []byte
	format := sflowFlowSample
	if expanded {
		format = sflowExpanded
		sample = cat(be32(1), be32(0), be32(3), be32(rate), be32(0), be32(0), make([]byte, 16), be32(1), record)
	} else {
		sample = cat(be32(1), be32(3), be32(rate), be32(0), be32(0), be32(1), be32(2), be32(1), record)
	}
	counter := cat(be32(2), be32(8), make([]byte, 8)) // a counter sample, skipped
	return cat(be32(5), be32(1), []byte{192, 0, 2, 9}, be32(0), be32(1), be32(1000), be32(2),
		counter, be32(format), be32(len(sample)), sample)
}

func ethIPv4TCP(src, dst [4]byte, sp, dp int, vlan bool) []byte {
	eth := cat(make([]byte, 12))
	if vlan {
		eth = cat(eth, be16(0x8100), be16(42))
	}
	ip := cat([]byte{0x45, 0}, be16(40), be32(0), []byte{64, 6}, be16(0), src[:], dst[:])
	tcp := cat(be16(sp), be16(dp), be32(1), be32(0), []byte{0x50, 0x02}, be16(0), be32(0))
	return cat(eth, be16(0x0800), ip, tcp)
}

func TestSFlow(t *testing.T) {
	c := Context{Now: t0, Sender: "192.0.2.9", Host: "switch-1.acme.example"}
	for _, expanded := range []bool{false, true} {
		out := AdaptSFlow(sflowDatagram(ethIPv4TCP([4]byte{10, 0, 0, 5}, [4]byte{198, 51, 100, 7}, 40000, 443, true), 512, expanded), c)
		if len(out) != 1 {
			t.Fatalf("expanded=%v: %d", expanded, len(out))
		}
		e := decodeRec(t, out[0])
		// 58-byte header (one VLAN tag) + 100: frame length 158, × 512.
		if e.Host != "switch-1.acme.example" || e.DstIP.String() != "198.51.100.7" || e.DstPort != 443 || e.Attrs["sampling_rate"] != "512" ||
			e.Attrs["bytes"] != "80896" || e.Attrs["packets"] != "512" || e.Outcome != monitor.OutcomeUnknown || !e.Time.Equal(t0) {
			t.Fatalf("%+v", e)
		}
	}
	for name, b := range map[string][]byte{
		"empty":     nil,
		"version":   cat(be32(4), be32(1)),
		"agent":     cat(be32(5), be32(3)),
		"truncated": sflowDatagram(ethIPv4TCP([4]byte{10, 0, 0, 5}, [4]byte{10, 0, 0, 6}, 1, 2, false), 1, false)[:60],
		"samples":   cat(be32(5), be32(1), []byte{192, 0, 2, 9}, be32(0), be32(1), be32(1000), be32(maxSFlowSamples+1)),
	} {
		got := AdaptSFlow(b, c)
		if len(got) == 0 {
			t.Fatalf("%s: nothing", name)
		}
		refusedRec(t, got[len(got)-1])
	}
	// A non-IP frame is no flow.
	if got := AdaptSFlow(sflowDatagram(cat(make([]byte, 12), be16(0x0806), make([]byte, 28)), 1, false), c); len(got) != 0 {
		t.Fatalf("%d", len(got))
	}
}

func TestSFlowListenerAndConfig(t *testing.T) {
	l, err := Listen(ListenerConfig{Source: "s", Network: "udp", Addr: "127.0.0.1:0", Allow: loopback, Format: FormatSFlow, Host: "switch-1.acme.example", Clock: clk{}})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	c, _ := net.Dial("udp", l.Addr())
	defer c.Close()
	_, _ = c.Write(sflowDatagram(ethIPv4TCP([4]byte{10, 0, 0, 5}, [4]byte{10, 0, 0, 6}, 1, 22, false), 1, false))
	got := nextWithin(t, l, 5*time.Second)
	if e := decodeRec(t, got[0]); e.Host != "switch-1.acme.example" || e.DstPort != 22 {
		t.Fatalf("%+v", e)
	}
	env := map[string]string{EnvSFlowSource: "sw-1", EnvSFlowListen: "127.0.0.1:6343", EnvSFlowAllow: "192.0.2.0/24", EnvSFlowHost: "switch-1.acme.example"}
	specs, err := FromEnv(func(k string) string { return env[k] })
	if err != nil || len(specs) != 1 || specs[0].Format != FormatSFlow || specs[0].Kind != KindNetFlow || specs[0].Host != "switch-1.acme.example" {
		t.Fatalf("%+v %v", specs, err)
	}
	delete(env, EnvSFlowAllow)
	if _, err := FromEnv(func(k string) string { return env[k] }); err == nil {
		t.Fatal("sflow listener without allowed agents accepted")
	}
}

// Whatever a datagram holds, the decoders neither panic nor exceed their
// bounds, and each record is an event or a known refusal.
func FuzzFlowDecoders(f *testing.F) {
	f.Add(v9(7, v9Template(), set(256, v9Record([4]byte{10, 0, 0, 5}, [4]byte{1, 2, 3, 4}, 1, 2, 6, 0x10, 1, 1, 1))))
	f.Add(ipfix(1, set(2, cat(be16(300), be16(1), be16(96), be16(0xffff))), set(300, []byte{255, 0, 3, 'a', 'b', 'c'})))
	f.Add(sflowDatagram(ethIPv4TCP([4]byte{10, 0, 0, 5}, [4]byte{10, 0, 0, 6}, 1, 22, true), 1, true))
	f.Fuzz(func(t *testing.T, b []byte) {
		d := NewFlowDecoder()
		c := Context{Now: t0, Sender: "192.0.2.1"}
		// Twice: a datagram may carry the template its own data needs.
		for i := 0; i < 2; i++ {
			out := d.Decode(b, c)
			if len(out) > maxFlowsPerDatagram+1 {
				t.Fatalf("%d records", len(out))
			}
			for _, r := range out {
				if _, err := monitor.Decode(r, t0, lim); err != nil && monitor.ReasonOf(err) == "" {
					t.Fatal(err)
				}
			}
		}
		for _, r := range AdaptSFlow(b, c) {
			if _, err := monitor.Decode(r, t0, lim); err != nil && monitor.ReasonOf(err) == "" {
				t.Fatal(err)
			}
		}
	})
}
