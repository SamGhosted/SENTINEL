// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//go:build linux

package enforce

import (
	"context"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

func TestNFTElements(t *testing.T) {
	_, els, err := elements(netip.MustParsePrefix("203.0.113.7/32"))
	if err != nil || len(els) != 2 || net.IP(els[1].Key).String() != "203.0.113.8" || !els[1].IntervalEnd {
		t.Fatalf("%v %+v", err, els)
	}
	_, els, _ = elements(netip.MustParsePrefix("2001:db8::/64"))
	if net.IP(els[1].Key).String() != "2001:db8:0:1::" {
		t.Fatalf("%+v", els)
	}
	if _, _, err := elements(netip.MustParsePrefix("255.255.255.255/32")); err == nil {
		t.Fatal("last address accepted")
	}
}

// loopbackUp brings lo up in the test's network namespace (no ip tool).
func loopbackUp(t *testing.T) {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	var ifr [40]byte
	copy(ifr[:], "lo")
	*(*uint16)(unsafe.Pointer(&ifr[16])) = unix.IFF_UP | unix.IFF_LOOPBACK | unix.IFF_RUNNING
	if _, _, e := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), unix.SIOCSIFFLAGS, uintptr(unsafe.Pointer(&ifr[0]))); e != 0 {
		t.Fatal(e)
	}
}

func dialFrom(src string, addr string) error {
	d := net.Dialer{Timeout: 700 * time.Millisecond, LocalAddr: &net.TCPAddr{IP: net.ParseIP(src)}}
	c, err := d.Dial("tcp", addr)
	if err == nil {
		c.Close()
	}
	return err
}

// TestNFTablesLive runs against the real kernel, in a throw-away network
// namespace: GHOST_NFT_NETNS=1 unshare -rn go test -run TestNFTablesLive.
// A block really drops the address's traffic, the lift restores it, the
// client's own table is never touched, and a restart keeps the blocks.
func TestNFTablesLive(t *testing.T) {
	if os.Getenv("GHOST_NFT_NETNS") != "1" {
		t.Skip("run in a disposable network namespace with GHOST_NFT_NETNS=1")
	}
	loopbackUp(t)
	// The client's own ruleset, which GHOST must leave alone.
	if out, err := exec.Command("nft", "add table inet client; add chain inet client in { type filter hook input priority 0; policy accept; }; add rule inet client in tcp dport 9 drop").CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	addr := ln.Addr().String()
	n, err := NewNFTables("")
	if err != nil {
		t.Fatal(err)
	}
	defer n.Remove()
	if err := dialFrom("127.0.0.2", addr); err != nil {
		t.Fatalf("before the block: %v", err)
	}
	ctx := context.Background()
	ref, err := n.Block(ctx, netip.MustParsePrefix("127.0.0.2/32"), "test")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := n.Block(ctx, netip.MustParsePrefix("127.0.0.2/32"), "again"); err != nil {
		t.Fatalf("block not idempotent: %v", err)
	}
	if err := dialFrom("127.0.0.2", addr); err == nil {
		t.Fatal("blocked address still connects")
	}
	if err := dialFrom("127.0.0.3", addr); err != nil {
		t.Fatalf("another address was blocked: %v", err)
	}
	// A restart of the bridge keeps the blocks in force.
	n2, err := NewNFTables("")
	if err != nil {
		t.Fatal(err)
	}
	if ok, _ := n2.Holds(netip.MustParsePrefix("127.0.0.2/32")); !ok {
		t.Fatal("block lost on restart")
	}
	if err := n2.Unblock(ctx, ref); err != nil {
		t.Fatal(err)
	}
	if err := n2.Unblock(ctx, ref); err != nil {
		t.Fatalf("lift not idempotent: %v", err)
	}
	if err := dialFrom("127.0.0.2", addr); err != nil {
		t.Fatalf("after the lift: %v", err)
	}
	if _, err := n2.Block(ctx, netip.MustParsePrefix("2001:db8::/48"), "v6"); err != nil {
		t.Fatalf("IPv6: %v", err)
	}
	out, _ := exec.Command("nft", "list", "table", "inet", "client").CombinedOutput()
	if !strings.Contains(string(out), "tcp dport 9 drop") {
		t.Fatalf("client's table changed:\n%s", out)
	}
}

// TestBridgeWithNFTablesLive: an order from GHOST lands in the kernel set,
// survives a restart of the bridge, and is lifted at its term.
func TestBridgeWithNFTablesLive(t *testing.T) {
	if os.Getenv("GHOST_NFT_NETNS") != "1" {
		t.Skip("run in a disposable network namespace with GHOST_NFT_NETNS=1")
	}
	n, err := NewNFTables("")
	if err != nil {
		t.Fatal(err)
	}
	defer n.Remove()
	dir := t.TempDir()
	c := &clock{t: time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)}
	cfg := Config{Token: tok, Backend: n, StateFile: dir + "/state.json", Clock: c.now}
	b, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if w := post(t, b, tok, order("203.0.113.9", 600)); w.Code != 201 {
		t.Fatalf("apply: %d %s", w.Code, w.Body)
	}
	p := netip.MustParsePrefix("203.0.113.9/32")
	if ok, err := n.Holds(p); err != nil || !ok {
		t.Fatalf("not in the kernel: %v", err)
	}
	n2, _ := NewNFTables("")
	b2, err := New(Config{Token: tok, Backend: n2, StateFile: dir + "/state.json", Clock: c.now})
	if err != nil {
		t.Fatal(err)
	}
	c.add(11 * time.Minute)
	if k := b2.Expire(context.Background()); k != 1 {
		t.Fatalf("lifted %d", k)
	}
	if ok, _ := n.Holds(p); ok {
		t.Fatal("still blocked after its term")
	}
}
