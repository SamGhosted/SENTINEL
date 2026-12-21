// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Command ghost-dns is the home mode's DNS filter (docs/ghost/MAISON.md):
//
//	ghost-dns -workspace /var/lib/ghost-console/main [-listen :53] [-upstream 9.9.9.9:53,149.112.112.112:53,1.1.1.2:53,1.0.0.2:53]
//
// It answers the devices of the home (private addresses only), refuses the
// domains of the blocking lists (pkgdb/dns-*.hosts, kept up to date by
// ghost-updater, and maison/listes/*.txt, the owner's own list) and
// forwards everything else. It writes only the blocked lookups
// (maison/dns/bloques.jsonl) and the addresses of the devices seen
// (maison/dns/clients.json), never the other names looked up.
package main

import (
	"context"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/SamGhosted/SENTINEL/ghost/internal/homedns"
)

func main() {
	fs := flag.NewFlagSet("ghost-dns", flag.ExitOnError)
	ws := fs.String("workspace", "/var/lib/ghost-console/main", "console workspace")
	listen := fs.String("listen", ":53", "address to answer on (UDP and TCP)")
	upstream := fs.String("upstream", "9.9.9.9:53,149.112.112.112:53,1.1.1.2:53,1.0.0.2:53", "resolvers the other questions go to, in order (Quad9, then Cloudflare's malware-blocking resolvers)")
	_ = fs.Parse(os.Args[1:])

	dir := filepath.Join(*ws, "maison", "dns")
	own := filepath.Join(*ws, "maison", "listes")
	for _, d := range []string{dir, own} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			fmt.Fprintln(os.Stderr, "ghost-dns:", err)
			os.Exit(1)
		}
	}
	var ups []string
	for _, u := range strings.Split(*upstream, ",") {
		if u = strings.TrimSpace(u); u != "" {
			if _, _, err := net.SplitHostPort(u); err != nil {
				fmt.Fprintln(os.Stderr, "ghost-dns: -upstream: host:port expected:", u)
				os.Exit(2)
			}
			ups = append(ups, u)
		}
	}
	pc, err := net.ListenPacket("udp", *listen)
	if err != nil {
		fmt.Fprintln(os.Stderr, "ghost-dns:", err)
		os.Exit(1)
	}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		fmt.Fprintln(os.Stderr, "ghost-dns:", err)
		os.Exit(1)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	s := &homedns.Server{Upstream: ups, Dir: dir, Lists: []string{filepath.Join(*ws, "pkgdb"), own}}
	s.Reload()
	fmt.Fprintf(os.Stderr, "ghost-dns: answering on %s, forwarding to %s\n", pc.LocalAddr(), strings.Join(ups, ", "))
	go func() {
		if err := s.ServeTCP(ctx, ln); err != nil {
			fmt.Fprintln(os.Stderr, "ghost-dns: tcp:", err)
		}
	}()
	if err := s.Serve(ctx, pc); err != nil {
		fmt.Fprintln(os.Stderr, "ghost-dns:", err)
		os.Exit(1)
	}
	_ = s.Flush()
}
