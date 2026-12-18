// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package udpdiscovery

import (
	"encoding/binary"
	"net"
	"strings"
	"testing"

	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/netinv"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/netinv/netinvtest"
)

// server answers the datagrams it receives with reply (nil: stays silent).
func server(t *testing.T, reply func(req []byte) []byte) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if r := reply(append([]byte(nil), buf[:n]...)); r != nil {
				_, _ = pc.WriteTo(r, from)
			}
		}
	}()
	return pc.LocalAddr().String()
}

// originalQuestions is the table as shipped; run swaps in a one-port copy.
var originalQuestions = questions

// run probes addr as if it were port (the question is chosen by port).
func run(t *testing.T, addr string, asPort int) netinv.Report {
	t.Helper()
	saved := originalQuestions
	t.Cleanup(func() { questions = originalQuestions })
	_, p, _ := net.SplitHostPort(addr)
	var real int
	for _, c := range p {
		real = real*10 + int(c-'0')
	}
	if q, ok := saved[asPort]; ok {
		questions = map[int]question{real: q}
	} else {
		questions = map[int]question{}
	}
	ev := netinvtest.Run(t, New(Config{Egress: netinvtest.Opener{}}), addr, "udp", nil)
	rep, err := netinv.DecodeReport(ev, ReportFormat, Name)
	if err != nil {
		t.Fatal(err)
	}
	b, err := Findings(ev)
	if err != nil {
		t.Fatal(err)
	}
	_ = b
	return rep
}

func TestDNSAndNTPAnswersAreIdentified(t *testing.T) {
	dns := server(t, func(q []byte) []byte {
		r := append([]byte(nil), q...)
		r[2] |= 0x80 // QR
		r[3] |= 0x80 // recursion available
		return r
	})
	rep := run(t, dns, 53)
	if s := string(rep.Hosts[0].Services[0]); !strings.Contains(s, `"dns"`) || !strings.Contains(s, "recursion available true") {
		t.Fatalf("dns: %s", s)
	}
	ntp := server(t, func(q []byte) []byte {
		if len(q) != 48 || q[0]&0x07 != 3 {
			t.Errorf("not an NTP client request: %x", q)
		}
		r := make([]byte, 48)
		r[0], r[1] = 0x24, 2 // VN 4, mode 4; stratum 2
		return r
	})
	if s := string(run(t, ntp, 123).Hosts[0].Services[0]); !strings.Contains(s, "stratum 2") {
		t.Fatalf("ntp: %s", s)
	}
}

func TestSNMPv3DiscoveryCarriesNoCredential(t *testing.T) {
	got := make(chan []byte, 1)
	addr := server(t, func(q []byte) []byte {
		select {
		case got <- q:
		default:
		}
		// Report: version 3, header with the same msgID, USM with an engine ID.
		top, _, _ := netinv.BERParse(q)
		parts, _ := netinv.BERChildren(top.Content)
		hdr, _ := netinv.BERChildren(parts[1].Content)
		usm := netinv.BERTLV(0x04, netinv.BERTLV(0x30, netinv.BERTLV(0x04, []byte{0x80, 0, 0, 9, 3})))
		return netinv.BERTLV(0x30, append(append(netinv.BERInt(0x02, 3), netinv.BERTLV(0x30, netinv.BERTLV(0x02, hdr[0].Content))...), usm...))
	})
	rep := run(t, addr, 161)
	if s := string(rep.Hosts[0].Services[0]); !strings.Contains(s, "engine ID 8000000903") {
		t.Fatalf("snmp: %s", s)
	}
	if q := string(<-got); strings.Contains(q, "public") || strings.Contains(q, "private") {
		t.Fatal("the discovery must carry no community")
	}
}

func TestUnknownPortGetsAnEmptyDatagramAndSilenceMakesNoClaim(t *testing.T) {
	got := make(chan int, 1)
	answering := server(t, func(q []byte) []byte {
		select {
		case got <- len(q):
		default:
		}
		return []byte("x")
	})
	rep := run(t, answering, 9999)
	if n := <-got; n != 0 || len(rep.Hosts) != 1 || strings.Contains(strings.ReplaceAll(string(rep.Hosts[0].Services[0]), " ", ""), `"identified":true`) {
		t.Fatalf("unknown port: sent %d bytes, %+v", n, rep.Hosts)
	}
	silent := server(t, func([]byte) []byte { return nil })
	if rep := run(t, silent, 53); len(rep.Hosts) != 0 {
		t.Fatalf("silence must make no claim: %+v", rep.Hosts)
	}
}

func TestNetBIOSAnswer(t *testing.T) {
	addr := server(t, func(q []byte) []byte {
		r := make([]byte, 12+34+10+1+18)
		copy(r, q[:2])
		r[2] = 0x84
		binary.BigEndian.PutUint16(r[6:], 1)
		p := 12 + 34 + 10
		r[p] = 1
		copy(r[p+1:], "FILESERVER     ")
		return r
	})
	if s := string(run(t, addr, 137).Hosts[0].Services[0]); !strings.Contains(s, "FILESERVER") {
		t.Fatalf("netbios: %s", s)
	}
}
