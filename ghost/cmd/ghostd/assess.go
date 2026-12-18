// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"math/bits"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/app"
	"github.com/SamGhosted/SENTINEL/ghost/internal/catalog"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/discovery"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/fingerprint"
	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
	"github.com/SamGhosted/SENTINEL/ghost/internal/inventory"
	"github.com/SamGhosted/SENTINEL/ghost/internal/isolation"
	"github.com/SamGhosted/SENTINEL/ghost/internal/mandate"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/modules/red"
	"github.com/SamGhosted/SENTINEL/ghost/internal/netmap"
	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
	"github.com/SamGhosted/SENTINEL/ghost/internal/report"
	"github.com/SamGhosted/SENTINEL/ghost/internal/vuln"
)

// assessPorts is the short, common service-port list the assessment looks at
// when the operator declares none. Chosen to recognise the usual home and
// office devices without a long scan.
// assessPorts is the infrastructure profile (lab correction C10): remote
// administration, file sharing, databases, remote execution, directories,
// web consoles and management interfaces. Large ranges are cut into slices
// so that addresses x ports stays within the discovery budget.
var assessPorts = []int{
	21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 389, 443, 445, 465, 512, 513, 514, 587, 631,
	636, 873, 993, 995, 1099, 1433, 1521, 1524, 2049, 2121, 2375, 3000, 3128, 3306, 3389, 3632,
	5000, 5432, 5900, 5985, 5986, 6000, 6379, 6667, 8000, 8009, 8080, 8180, 8443, 8888, 9000,
	9090, 9100, 9200, 10000, 11211, 27017,
}

// assessHTTPPorts are read as HTTP when found open (web consoles and
// application servers on non-standard ports).
var assessHTTPPorts = []int{3000, 5000, 8000, 8180, 8888, 9000, 9090, 9200, 10000}

const (
	assessOrg        = "self"
	assessMandateID  = "m-assess"
	assessConnBudget = 500 // stay below discovery's 512-connection ceiling
	assessMaxChunks  = 64  // refuse to sweep an unreasonably large space at once
)

// cmdAssess is the one-command assessment of a network the operator owns. It
// needs no running daemon, no mandate file and no manual setup: it detects the
// network (or takes -range), asks for a single ownership confirmation, builds
// the whole guarded path in this process (decision point, signed token, egress
// controller, journal), sweeps the range in budget-sized chunks through the
// existing read-only engines, optionally correlates a CVE data set supplied
// offline, writes a signed report, and prints a plain-language summary.
func cmdAssess(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := newFlags("assess", stderr)
	own := fs.Bool("i-own-this-network", false, "confirm you own or administer this network and authorize a read-only assessment of it (required)")
	operator := fs.String("operator", "", "name of the operator who authorizes the assessment (required)")
	rangeArg := fs.String("range", "", "network `range` (CIDR); default: auto-detected from this machine's own interfaces")
	data := fs.String("data", envOr("GHOST_DATA_DIR", ".ghost-dev"), "data directory for the journal (ledger) and key")
	cvePath := fs.String("cve", "", "optional CVE data set (json, ghost.cvedata.v1) to correlate offline")
	portsArg := fs.String("ports", "", "TCP `ports` to look at, comma separated (default: a short list of common service ports)")
	out := fs.String("out", "", "write the report to this `file`; default: report.(md|json|txt) under -data")
	format := fs.String("format", "text", "report `format`: text (plain language), markdown or json")
	invPath := fs.String("inventory", "", "optional central inventory `file`; mapped devices are recorded in it (discovery feeds the parc)")
	period := fs.Duration("period", 0, "keep discovering: re-run the sweep every `duration` (e.g. 30m) to keep the inventory fresh; requires -inventory; runs until interrupted")
	isol := fs.String("engine-isolation", "auto", "engine isolation: auto (isolate; on Linux refuse if isolation is unavailable, elsewhere degraded), required, degraded or off")
	if fs.Parse(args) != nil || fs.NArg() != 0 {
		return exitUsage
	}
	if !*own || strings.TrimSpace(*operator) == "" {
		fmt.Fprintln(stderr, "assess needs -i-own-this-network and -operator NAME (you confirm you own the network you assess)")
		return exitUsage
	}
	if *period > 0 && strings.TrimSpace(*invPath) == "" {
		fmt.Fprintln(stderr, "assess -period needs -inventory FILE (the continuous discovery keeps that inventory fresh)")
		return exitUsage
	}
	if *format != "text" && *format != "markdown" && *format != "json" {
		fmt.Fprintf(stderr, "unknown format %q (text, markdown or json)\n", *format)
		return exitUsage
	}
	ports, err := assessResolvePorts(*portsArg)
	if err != nil {
		return fail(stderr, err)
	}
	prefixes, err := assessRanges(*rangeArg)
	if err != nil {
		return fail(stderr, err)
	}
	chunks, err := assessChunks(prefixes, len(ports))
	if err != nil {
		return fail(stderr, err)
	}

	iso, err := assessIsolation(*isol, stderr)
	if err != nil {
		return fail(stderr, err)
	}
	var cveData []byte
	if *cvePath != "" {
		if cveData, err = os.ReadFile(*cvePath); err != nil { // #nosec G304 -- a data set path the operator chose
			return fail(stderr, fmt.Errorf("reading CVE data set: %w", err))
		}
	}
	now := time.Now().UTC()
	res, rep, err := runAssess(ctx, assessRunOptions{
		DataDir: *data, Operator: *operator, Chunks: chunks, Ports: ports, Isolation: iso, CVEData: cveData, Now: now,
		Note:          func(format string, a ...any) { fmt.Fprintf(stderr, format, a...) },
		InventoryPath: *invPath,
	})
	if err != nil {
		return fail(stderr, err)
	}
	outPath := *out
	if outPath == "" {
		outPath = filepath.Join(*data, "report."+map[string]string{"text": "md", "markdown": "md", "json": "json"}[*format])
	}
	var repBytes []byte
	if *format == "json" {
		if repBytes, err = rep.Marshal(); err != nil {
			return fail(stderr, err)
		}
	} else {
		repBytes = []byte(rep.RenderMarkdown())
	}
	if err := os.WriteFile(outPath, repBytes, 0o600); err != nil { // #nosec G306 -- report under the operator's own -data directory
		return fail(stderr, fmt.Errorf("writing report: %w", err))
	}

	fmt.Fprint(stdout, assessSummary(res, *operator, now, outPath))

	if *period > 0 {
		fmt.Fprintf(stderr, "continuous discovery: re-running every %s (Ctrl-C to stop)\n", *period)
		ticker := time.NewTicker(*period)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return exitOK
			case <-ticker.C:
				cycle := time.Now().UTC()
				cres, _, cerr := runAssess(ctx, assessRunOptions{
					DataDir: *data, Operator: *operator, Chunks: chunks, Ports: ports, Isolation: iso, CVEData: cveData, Now: cycle,
					Note:          func(format string, a ...any) { fmt.Fprintf(stderr, format, a...) },
					InventoryPath: *invPath,
				})
				if cerr != nil {
					if ctx.Err() != nil {
						return exitOK
					}
					fmt.Fprintf(stderr, "note: discovery cycle failed: %v\n", cerr)
					continue
				}
				fmt.Fprintf(stderr, "%s: inventory refreshed (%d équipement(s), %d constat(s))\n",
					cycle.Format("15:04:05"), len(cres.Devices), len(cres.Findings))
			}
		}
	}
	return exitOK
}

// assessRunOptions is the core of one assessment, independent of how it was
// requested (the CLI's own flags, or the web console's guarded action).
type assessRunOptions struct {
	DataDir   string
	Operator  string
	Chunks    []netip.Prefix
	Ports     []int
	Isolation *isolation.Config
	CVEData   []byte // optional, already read and bounded by the caller
	// Proof, when set, is a real ownership proof (ghostd engage: DNS TXT or
	// .well-known, verified) used for every chunk instead of the operator's
	// attestation of the local self-assessment.
	Proof *model.OwnershipProof
	Now   time.Time
	// Note logs a per-chunk problem (a chunk not mapped, a failed CVE
	// correlation); the assessment continues (Result.Partial is set). Nil is
	// fine (the note is dropped).
	Note func(format string, a ...any)
	// InventoryPath, when set, is the path of the central inventory file (E2):
	// every mapped device is fed into it as a discovery observation and the
	// inventory is saved at the end of the sweep. Empty means no inventory.
	InventoryPath string
}

// runAssess builds the whole guarded path in this process (its own store,
// development mandate, decision point, signed token, egress controller,
// journal — isolated from any other GHOST instance's ledger by DataDir) and
// sweeps the given chunks through the existing read-only engines. It is the
// one piece shared by "ghostd assess" and the web console's guarded assess
// action: same mandate shape, same L2 ceiling, same engines, same journal.
func runAssess(ctx context.Context, opt assessRunOptions) (assessResult, report.Report, error) {
	note := opt.Note
	if note == nil {
		note = func(string, ...any) {}
	}
	store := policy.NewMemStore()
	assetIDs := make([]string, len(opt.Chunks))
	for i, c := range opt.Chunks {
		id := fmt.Sprintf("a-net-%d", i)
		assetIDs[i] = id
		store.PutAsset(model.Asset{ID: id, OrgID: assessOrg, Kind: model.AssetIPRange, Identifier: c.String()})
		// The operator's ownership confirmation stands in as the development
		// ownership proof (the GHOSTD dev model); a production engagement uses
		// the ownership module instead.
		if opt.Proof != nil {
			pr := *opt.Proof
			pr.AssetID = id
			store.PutProof(pr)
		} else {
			store.PutProof(model.OwnershipProof{AssetID: id, Method: model.ProofAttested, VerifiedAt: opt.Now.Add(-time.Minute), ExpiresAt: opt.Now.Add(24 * time.Hour), Valid: true})
		}
	}
	red.Module{}.Register(store)
	store.AddOperator(assessMandateID, opt.Operator)

	book, keys, err := assessMandate(ctx, assetIDs, opt.Now)
	if err != nil {
		return assessResult{}, report.Report{}, err
	}
	application, err := app.New(app.Config{
		DataDir:     opt.DataDir,
		KeyPath:     filepath.Join(opt.DataDir, "dev-signing.key"),
		Stores:      store,
		Mandates:    book,
		MandateKeys: keys,
		Engines:     red.Module{Isolation: opt.Isolation}.Factories(),
	})
	if err != nil {
		return assessResult{}, report.Report{}, err
	}
	defer func() { _ = application.Close(context.WithoutCancel(ctx)) }()

	submit := func(ctx context.Context, req model.ActionRequest) (netmap.Outcome, error) {
		o, err := application.Submit(ctx, req)
		if err != nil {
			return netmap.Outcome{}, err
		}
		return netmap.Outcome{Status: string(o.Status), Reasons: o.Decision.Reasons, Evidence: o.Result.Evidence}, nil
	}
	driver := &netmap.Driver{
		Submit:      submit,
		Discovery:   discovery.New(discovery.Config{}),
		Fingerprint: fingerprint.New(fingerprint.Config{}),
	}

	res := assessResult{Ranges: opt.Chunks, Ports: opt.Ports}
	var inv *inventory.Inventory
	if opt.InventoryPath != "" {
		if inv, err = inventory.Load(opt.InventoryPath); err != nil {
			return assessResult{}, report.Report{}, fmt.Errorf("loading inventory: %w", err)
		}
	}
	seen := map[string]bool{}
	for i, c := range opt.Chunks {
		ev, m, err := driver.Map(ctx, netmap.Params{
			MandateID: assessMandateID, RequestedBy: opt.Operator, Range: c.String(),
			Ports: opt.Ports, HTTPPorts: assessHTTPPorts, Rate: 15, RunID: fmt.Sprintf("assess-%d", i),
		})
		if err != nil {
			note("note: %s not mapped: %v\n", c, err)
			res.Partial = true
			continue
		}
		res.Devices = append(res.Devices, m.Devices...)
		if inv != nil {
			inv.FromNetmap(m, opt.Now)
		}
		assessAccumulate(&res.Findings, seen, mapFindings(ev))
		if opt.CVEData != nil {
			if vev, _, err := vuln.Analyze(opt.CVEData, ev); err == nil {
				assessAccumulate(&res.Findings, seen, vulnFindings(vev))
				res.CVEChecked = true
			} else {
				note("note: CVE correlation on %s failed: %v\n", c, err)
			}
		}
	}

	if inv != nil {
		if err := inv.Save(opt.InventoryPath); err != nil {
			return assessResult{}, report.Report{}, fmt.Errorf("saving inventory: %w", err)
		}
	}

	cov := catalog.Coverage(catalog.Catalog())
	ports := make([]string, len(opt.Ports))
	for i, p := range opt.Ports {
		ports[i] = strconv.Itoa(p)
	}
	scope := "réseau(x) : " + assessJoinPrefixes(opt.Chunks) +
		" ; auto-évaluation locale, lecture seule, jusqu'au niveau L2 ; " +
		fmt.Sprintf("%d port(s) TCP examinés : %s", len(opt.Ports), strings.Join(ports, ", "))
	rep, err := report.Build(report.Options{
		Title: "GHOST network assessment", Scope: scope, GeneratedAt: opt.Now, Findings: res.Findings, Coverage: &cov,
	})
	if err != nil {
		return assessResult{}, report.Report{}, err
	}
	return res, rep, nil
}

// assessResult gathers what the sweep found.
type assessResult struct {
	Ranges     []netip.Prefix
	Devices    []netmap.Device
	Findings   []finding.Finding
	Ports      []int
	CVEChecked bool
	Partial    bool
}

func assessAccumulate(into *[]finding.Finding, seen map[string]bool, b finding.Batch) {
	for _, f := range b.Findings {
		if !seen[f.ID] {
			seen[f.ID] = true
			*into = append(*into, f)
		}
	}
}

func mapFindings(ev []byte) finding.Batch {
	b, err := netmap.Findings(ev)
	if err != nil {
		return finding.Batch{}
	}
	return b
}

func vulnFindings(ev []byte) finding.Batch {
	b, err := vuln.Findings(ev)
	if err != nil {
		return finding.Batch{}
	}
	return b
}

// assessWebPorts is the "web" profile: web servers and application servers
// on their usual and alternative ports.
var assessWebPorts = []int{80, 443, 3000, 5000, 8000, 8008, 8080, 8081, 8180, 8443, 8888, 9000, 9090, 9443, 10000}

// assessResolvePorts reads -ports: empty or "infra" (the infrastructure
// profile), "web", or a comma-separated list of ports and ranges (8000-8010).
// It accepts everything the console's "Évaluer le réseau" form accepts.
func assessResolvePorts(arg string) ([]int, error) {
	switch strings.TrimSpace(arg) {
	case "", "infra":
		return assessPorts, nil
	case "web":
		return assessWebPorts, nil
	}
	seen := map[int]bool{}
	var out []int
	for _, f := range strings.Split(arg, ",") {
		f = strings.TrimSpace(f)
		lo, hi, isRange := strings.Cut(f, "-")
		a, err := strconv.Atoi(lo)
		b := a
		if err == nil && isRange {
			b, err = strconv.Atoi(hi)
		}
		if err != nil || a < 1 || b > 65535 || a > b {
			return nil, fmt.Errorf("invalid port %q (a port, a range such as 8000-8010, infra or web)", f)
		}
		if b-a >= 1024 {
			return nil, fmt.Errorf("port range %q too wide (1024 ports at most)", f)
		}
		for n := a; n <= b; n++ {
			if !seen[n] {
				seen[n] = true
				out = append(out, n)
			}
		}
	}
	return out, nil
}

// assessMandate builds and publishes an in-memory, self-signed development
// mandate (L2) covering the assets. The private key never leaves this call.
func assessMandate(ctx context.Context, assetIDs []string, now time.Time) (*app.MandateBook, mandate.KeyStore, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	keys := assessKeys{mandate.SignerKey{OrgID: assessOrg, Signer: "assess-officer", KeyID: "assess-key", PublicKey: pub}}
	book, err := app.NewMandateBook(keys)
	if err != nil {
		return nil, nil, err
	}
	m := model.Mandate{
		ID: assessMandateID, OrgID: assessOrg, AssetIDs: assetIDs, MaxLevel: model.L2, Version: 1,
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		Rules: model.RulesOfEngagement{MaxRequestsPerSecond: 500},
	}
	sig, err := mandate.Sign(m, "assess-officer", "assess-key", priv, now)
	if err != nil {
		return nil, nil, err
	}
	m.Signatories = []model.Signature{sig}
	if err := book.Publish(ctx, m, now); err != nil {
		return nil, nil, err
	}
	return book, keys, nil
}

type assessKeys struct{ key mandate.SignerKey }

func (k assessKeys) SignerKey(_ context.Context, orgID, keyID string) (mandate.SignerKey, error) {
	if orgID == k.key.OrgID && keyID == k.key.KeyID {
		return k.key, nil
	}
	return mandate.SignerKey{}, mandate.ErrKeyNotFound
}

// assessIsolation turns the -engine-isolation flag into a config. "auto"
// isolates when the OS allows it and otherwise falls back to degraded, with a
// warning, so the one command works on every platform.
func assessIsolation(mode string, stderr io.Writer) (*isolation.Config, error) {
	switch mode {
	case "required":
		return &isolation.Config{}, nil
	case "degraded":
		fmt.Fprintln(stderr, "warning: -engine-isolation=degraded: engines may run WITHOUT OS-level isolation")
		return &isolation.Config{AllowDegraded: true}, nil
	case "off":
		fmt.Fprintln(stderr, "warning: -engine-isolation=off: engines run in the host process, not isolated (tests only)")
		return nil, nil
	case "auto":
		if isolation.Available() {
			return &isolation.Config{}, nil
		}
		if runtime.GOOS == "linux" {
			// On Linux isolation is the promise: its absence is a host
			// problem (user namespaces disabled, a restricted container),
			// not something to work around silently (audit AUD-03).
			return nil, errIsolationUnavailable
		}
		fmt.Fprintln(stderr, "note: OS-level engine isolation exists only on Linux; running degraded (engines in the host process, still only through the egress controller).")
		return &isolation.Config{AllowDegraded: true}, nil
	default:
		return nil, fmt.Errorf("unknown -engine-isolation %q (auto, required, degraded or off)", mode)
	}
}

// interfacePrefixes lists the networks directly connected to this machine
// (every up, non-loopback interface, IPv4 and IPv6). It is a variable so
// that tests can stand in for the host's interfaces.
var interfacePrefixes = func() ([]netip.Prefix, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, fmt.Errorf("listing interfaces: %w", err)
	}
	var out []netip.Prefix
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			n, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip, ok := netip.AddrFromSlice(n.IP)
			if !ok {
				continue
			}
			ones, _ := n.Mask.Size()
			out = append(out, netip.PrefixFrom(ip.Unmap(), ones).Masked())
		}
	}
	return out, nil
}

// errIsolationUnavailable stops "auto" on a Linux host where the engines
// cannot be isolated: running them in the host process must be an explicit
// operator choice (-engine-isolation degraded), never a silent fallback.
var errIsolationUnavailable = errors.New("engine isolation is not available on this Linux host " +
	"(unprivileged user namespaces disabled, or a container without them); fix the host " +
	"(e.g. sysctl kernel.unprivileged_userns_clone=1, or run the container with user namespaces), " +
	"or accept explicitly to run the engines in the host process with -engine-isolation degraded")

// errRangeNotLocal refuses a -range that is not a private network directly
// connected to this machine. "assess" builds its own development mandate
// from the operator's confirmation: that shortcut is only acceptable for the
// operator's own local network. Anything else (a public range, a remote
// site reached through a VPN, a client network) needs a published mandate
// and a verified ownership proof: "ghostd netmap -mandate" or "ghostd autorun".
var errRangeNotLocal = errors.New("this range is not a private network directly connected to this machine; " +
	"assess only covers your own local network. For any other range, publish a mandate with a verified " +
	"ownership proof (DNS TXT, .well-known or signed attestation) and use \"ghostd netmap -mandate\" or \"ghostd autorun\"")

// privateAddr reports whether a is in a private range: RFC 1918 (IPv4) or
// unique local addresses fc00::/7 (IPv6).
func privateAddr(a netip.Addr) bool { return a.IsPrivate() }

// assessRanges returns the network(s) to assess: the given CIDR, which must be
// private and contained in a network directly connected to this machine, or
// by default the private IPv4 networks of this machine's own interfaces.
func assessRanges(arg string) ([]netip.Prefix, error) {
	local, err := interfacePrefixes()
	if err != nil {
		return nil, err
	}
	if s := strings.TrimSpace(arg); s != "" {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			a, aerr := netip.ParseAddr(s) // one machine: its own address
			if aerr != nil {
				return nil, fmt.Errorf("%q is not a network range (CIDR) or an address", arg)
			}
			p = netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen())
		}
		p = p.Masked()
		last := lastAddr(p)
		if !privateAddr(p.Addr()) || !privateAddr(last) {
			return nil, errRangeNotLocal
		}
		for _, l := range local {
			if privateAddr(l.Addr()) && l.Bits() <= p.Bits() && l.Contains(p.Addr()) {
				return []netip.Prefix{p}, nil
			}
		}
		return nil, errRangeNotLocal
	}
	seen := map[netip.Prefix]bool{}
	var out []netip.Prefix
	for _, p := range local {
		// Skip very large auto-detected networks (e.g. a container bridge
		// on a /16): they are rarely what the operator means and would need
		// a huge sweep. The operator can still target a part with -range.
		if !p.Addr().Is4() || !privateAddr(p.Addr()) || p.Bits() < 22 {
			continue
		}
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no private IPv4 network found on this machine; pass -range CIDR (a part of a private network of this machine)")
	}
	sort.Slice(out, func(i, j int) bool { return out[i].String() < out[j].String() })
	return out, nil
}

// lastAddr returns the last address of a masked prefix.
func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Addr().AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 1 << (7 - uint(i%8))
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

// assessChunks splits the prefixes into sub-prefixes small enough that one
// discovery request (addresses x ports) stays under the connection budget.
// IPv6 prefixes are passed through whole (the operator narrows them by hand).
func assessChunks(prefixes []netip.Prefix, ports int) ([]netip.Prefix, error) {
	if ports <= 0 {
		ports = 1
	}
	maxAddrs := assessConnBudget / ports
	if maxAddrs < 1 {
		return nil, fmt.Errorf("%d ports exceed the per-request budget; ask for fewer ports", ports)
	}
	hostBits := bits.Len(uint(maxAddrs)) - 1 // floor(log2(maxAddrs))
	var out []netip.Prefix
	for _, p := range prefixes {
		if !p.Addr().Is4() { // IPv6: do not auto-split
			out = append(out, p)
			if len(out) > assessMaxChunks {
				return nil, fmt.Errorf("the range needs more than %d sweeps; narrow it with -range", assessMaxChunks)
			}
			continue
		}
		subLen := 32 - hostBits
		if subLen < p.Bits() {
			subLen = p.Bits()
		}
		if subLen > 32 {
			subLen = 32
		}
		for _, c := range splitPrefix4(p, subLen) {
			out = append(out, c)
			if len(out) > assessMaxChunks {
				return nil, fmt.Errorf("the range needs more than %d sweeps; narrow it with -range", assessMaxChunks)
			}
		}
	}
	return out, nil
}

// splitPrefix4 returns the IPv4 sub-prefixes of p at length subLen (p itself
// when subLen <= p.Bits()).
func splitPrefix4(p netip.Prefix, subLen int) []netip.Prefix {
	if subLen <= p.Bits() {
		return []netip.Prefix{p}
	}
	a4 := p.Masked().Addr().As4()
	base := binary.BigEndian.Uint32(a4[:])
	step := uint32(1) << uint(32-subLen)
	count := 1 << (subLen - p.Bits())
	out := make([]netip.Prefix, 0, count)
	for i := 0; i < count; i++ {
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], base+uint32(i)*step)
		out = append(out, netip.PrefixFrom(netip.AddrFrom4(b), subLen))
	}
	return out
}

// covers reports whether the slices ps fill p exactly (no gap), so that a
// merged prefix never claims addresses that were not assessed.
func covers(p netip.Prefix, ps []netip.Prefix) bool {
	total := 0.0
	for _, x := range ps {
		if !p.Contains(x.Addr()) {
			return false
		}
		total += math.Pow(2, float64(x.Addr().BitLen()-x.Bits()))
	}
	return total == math.Pow(2, float64(p.Addr().BitLen()-p.Bits()))
}

// assessJoinPrefixes lists the ranges, merging the slices a range was cut
// into back into the smallest prefix that holds them all when they are
// contiguous (the report shows 10.66.0.0/24, not eight /27).
func assessJoinPrefixes(ps []netip.Prefix) string {
	if len(ps) > 1 {
		lo, hi := ps[0].Masked().Addr(), lastAddr(ps[len(ps)-1].Masked())
		for bits := ps[0].Bits(); bits >= 0; bits-- {
			p, err := lo.Prefix(bits)
			if err != nil {
				break
			}
			if p.Addr() == lo && p.Contains(hi) && lastAddr(p.Masked()) == hi && covers(p, ps) {
				return p.String()
			}
		}
	}
	s := make([]string, len(ps))
	for i, p := range ps {
		s[i] = p.String()
	}
	return strings.Join(s, ", ")
}
