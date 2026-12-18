// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"github.com/SamGhosted/SENTINEL/ghost/internal/approval"
	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/ctl"
	"github.com/SamGhosted/SENTINEL/ghost/internal/isolation"
)

// Exit codes of "submit": the command worked, the verdict is in the code.
const (
	exitOK       = 0
	exitError    = 1
	exitUsage    = 2
	exitDenied   = 10
	exitApproval = 11
	maxInput     = 2 << 20
)

const helpText = `ghostd: drive the GHOST core on this machine (docs/ghost/GHOSTD.md)

  ghostd serve [-data DIR] [-key FILE] [-sock FILE] [-anchors FILE]
  ghostd mandate sign    -in M.json -signer NAME -key-id ID [-out FILE]   (development signatory)
  ghostd mandate publish -in SIGNED.json [-as NAME]
  ghostd mandate list
  ghostd engines
  ghostd modules
  ghostd submit   -in REQUEST.json|- -as NAME       exit 0 executed, 10 denied, 11 awaiting approval
  ghostd findings get    -in REQUEST.json|- -as NAME [-format json|sarif] [-out FILE]
  ghostd findings export -in FINDINGS.json [-format sarif|json] [-out FILE]   offline
  ghostd findings diff   -before A.json -after B.json                         offline re-test comparison
  ghostd report   -in FINDINGS.json|- [-format markdown|json|sealed] [-key FILE] [-out FILE] [-title T] [-scope S]   offline client report; sealed = signed deliverable
  ghostd report-verify -in SEALED.json|- -pub KEYS.pem [-format markdown|json] [-out FILE]   verify a sealed report against a trusted key (never the key it claims)
  ghostd attack-coverage [-stix enterprise-attack.json] [-format json|md] [-out FILE]   dated ATT&CK coverage, checked against MITRE
  ghostd coverage [-format text|json]                                         offline methodology coverage map
  ghostd idgraph    -in EXPORT.json|- [-format text|json] [-out FILE]          offline identity escalation-path analysis
  ghostd attackpath -in INPUT.json|-  [-format text|json] [-out FILE]          offline attack-path composition
  ghostd adlive     -credential ID -addr host:636 -base DN [-format inventory|graph]   live read-only Active Directory reading over LDAPS, journaled (B44)
  ghostd idacquire  [-ad FILE|-] [-cloud FILE|-] [-k8s FILE|-] [-format json|text] [-out FILE]   offline: normalise a client identity inventory into an idgraph export (R5)
  ghostd host-audit -i-own-this-machine -operator NAME [-format text|json|findings] [-out FILE]   read-only inventory of THIS machine (journaled first)
  ghostd netmap   -range CIDR -mandate ID -as NAME [-ports P,..] [-rate N] [-format text|json|findings] [-out FILE]   map a mandated range (discovery then fingerprint, through the core)
  ghostd vuln     -data CVEDATA.json -in NETMAP|HOSTAUDIT.json|- [-format text|json|findings] [-out FILE]   offline CVE correlation
  ghostd assess   -i-own-this-network -operator NAME [-range CIDR] [-cve FILE] [-out FILE] [-format text|markdown|json]   one command: detect/confirm, map the network, report (no daemon, no manual mandate)
  ghostd autorun  -mandate ID -as NAME -targets T,.. -max-level L1..L4 [-campaign ID -campaign-techniques T,..] [declaration flags] [-identities FILE -bindings FILE] [-format markdown|json] [-out FILE]
                  autonomous assessment from one objective, by the guarded path only (R9); never approves on its own (halts fail closed if one is needed)
  ghostd cve update -out CVEDATA.json [-packages ECO:NAME,..] [-from HOSTAUDIT.json]   refresh the offline CVE data set from OSV (network; the engine stays offline)
  ghostd web      [-sock FILE] [-addr 127.0.0.1:PORT] [-as NAME] [-report FINDINGS.json] [-netmap MAP.json]   local read-only console (loopback only)
  ghostd approval present|status|approve|refuse|revoke -in REQUEST.json -as NAME [-reason TEXT] [-key-id ID -signing-key FILE | -signature B64]
  ghostd approval sign -in REQUEST.json -as NAME -key-id ID -signing-key FILE     offline: print the approval signature to paste in the console
  ghostd kill     -scope mandate|organisation|instance [-id ID] -as NAME [-lift]
  ghostd checkpoint [-anchors FILE]
  ghostd verify                                        checks the ledger like ghost-verify
  ghostd decommission -instance N -out DIR [-confirm N] [-retain-days 1825]   retire a stopped instance: verify, archive, remove secrets (ledger kept)
  ghostd agent-release sign|start|step ...         signed agent versions, rollout in waves (canary), withdrawn by itself
  ghostd pqkey -key F -use release|intel|approval|updater  post-quantum public key to trust for a signing key
  ghostd catalog health|correct -inventory F ...   unified asset catalogue: reconciled, unknown, silent; journaled corrections
  ghostd quantum -org O -cbom F [-ssh F] [-data F] [-previous F]   quantum readiness score, harvest-now exposure, migration dates, regressions
  ghostd cloudlive -provider entra|azure|aws ...   read-only identity and rights inventory (cloud.v1), journaled
  ghostd ha replicate -from DIR -to DIR -pub KEYS   copy the ledger to a standby without re-signing; refused if history differs
  ghostd upgrade status|migrate [-to N]   schema version of the data directory; migrate with snapshot and automatic rollback (daemon stopped)
  ghostd blue status [-as NAME]                        monitoring counters (blue module)
  ghostd blue ingest -source ID -in EVENTS.jsonl|- -as NAME   push events of a declared source
  ghostd blue alerts [-min SEVERITY] [-limit N] [-as NAME]      recent alerts, newest first
  ghostd blue query -org ORG -as NAME [-from T] [-to T] [-host H] [-user U] [-src IP] [-kind K] [-limit N] [-newest]
  ghostd blue hunt templates|list [-org ORG] [-retired]   hunting hypotheses (starting points, saved ones)
  ghostd blue hunt save -in HYPOTHESIS.json -as NAME    save a hypothesis (new version, journaled first)
  ghostd blue hunt run -id ID -as NAME [-from T] [-to T]   test it against the stored history (journaled)
  ghostd blue hunt retire -id ID -as NAME               retire it (kept in the book)
  ghostd blue case open -org ORG -title T [-severity S] [-alerts ID,…] -as NAME   open an investigation case
  ghostd blue case list|show|timeline|verify|export [-id ID] -as NAME   read (journaled), verify, export a case
  ghostd blue case link|note|status|collect -id ID -as NAME [...]      alerts, notes, status, artifacts (custody journaled)
  ghostd blue case verify-bundle -in BUNDLE.json        check an exported case offline
  ghostd blue feedback -alert ID -verdict true_positive|false_positive|benign [-comment T] -as NAME
  ghostd blue tuning -as NAME                           rule quality and tuning suggestions (applied by the administrator)
  ghostd blue exercise save -in EXERCISE.json|list|evaluate -id ID -as NAME   detection verification (§15.2)
  ghostd blue scenario save -id ID -case C -artifact A -expect RULES -as NAME | scenario list
  ghostd blue regress -as NAME                          replay the regression scenarios on the rules in use
  ghostd blue report -org ORG [-from T] [-to T] [-json] -as NAME   periodic report (reads the ledger, journaled)
  ghostd archaudit [-model m.json | -drawio d.xml] [-netmap map.json] -out rapport.md -svg schema.svg   architecture audit (E22), offline
  ghostd blue health                                    ok (exit 0) or degraded (exit 1), for a supervisor
  ghostd blue series -as NAME -org ORG -entity IP [-metric bytes_internet] [-resolution hour] [-since 24h]
  ghostd blue series -as NAME -list [-org ORG]          time series of the network view (E4)
  ghostd blue ack -alert ID -as NAME                    take an alert in charge: stops the on-call escalation (E9)
  ghostd blue oncall [-as NAME] [-set rota.json]        the on-call rota, who is on call, the open pages
  ghostd blue queue|claim|escalate|time|queue-report -as NAME [-alert ID] [-note T] [-minutes N]   analysts' queue (E17)
  ghostd blue grant|revoke|grants -as ADMIN [-subject EXPERT -orgs O -days N -reason R] [-id G]  time-limited expert access
  ghostd msp -clients clients.json -as EXPERT            provider board: every client, separately (E17)
  ghostd blue coverage [-json]                         MITRE ATT&CK coverage of the rules in use
  ghostd blue intel reload -as ADMIN                    read the indicator lists again (journaled first)
  ghostd blue investigate -alert ID -as NAME            case of an alert: evidence, related events, responses
  ghostd blue dashboard [-window MIN] [-json]          overview per organization, sources, pressure
  ghostd blue responses [-status S] [-limit N]          planned responses and the exact request to approve
  ghostd blue respond -id ID -as NAME                   submit a response (again, once approved)
  ghostd blue release -id ID -as NAME                   lift an applied response before its term (L5, journaled)
  ghostd blue halt -as NAME [-reason TEXT]              emergency stop of every response, at once
  ghostd blue resume -as ADMIN                          lift it (instance administrator, journaled first)
  ghostd demo     [-data DIR] [-key FILE | -ephemeral-key] [-anchors FILE]
  ghostd engage init -domain D -operator NAME -out FILE | verify -in FILE | run -in FILE [-out REPORT.md] [-pack P -trust T]
                  evaluate your own website: declare it, prove you own it (DNS TXT or .well-known), run, get the report
  ghostd intel keygen|build|verify|match ...              threat intelligence: signed knowledge pack, matched to an inventory (docs/ghost/VEILLE-MENACES.md)
  ghostd confaudit -in EXPORT.json[,..] [-format text|json|findings] | -list [-platform P]   configuration audit (CIS / ANSSI) of collector exports
  ghostd advisories match|web|sync ...   vendor CSAF and CERT-FR advisories, lifecycles, firmware and web technologies (offline)
  ghostd confimport -platform P -host NAME -in CONFIG [-out EXPORT.json]   equipment backup (mikrotik, pfsense, cisco-ios, fortigate, nginx, postgresql) → export for confaudit
  ghostd codeaudit -dir SRC | -archive SRC.zip -operator NAME [-history] [-osv DIR] [-sarif F] [-reviews F] [-format text|json|findings|cyclonedx]   source code audit, never run; codeaudit review -id ID -status S   auditor decision
  ghostd listen -iface IF -inventory FILE -operator NAME [-duration 5m]   learns the local segment by listening only (ARP, DHCP, mDNS, LLDP), sends nothing
  ghostd forensics collect|register|list|analyse|verify -case C ...   digital investigation: read-only collection, chain of custody, timeline, sealed file
  ghostd mockaudit grid|evidence-add|evidence-get|run -audit AUDIT.json ...   ISO 27001 mock audit: evidence, interviews, gaps, action plan, sealed report and SoA
  ghostd orgaudit -template -org NAME | -in ANSWERS.json [-format text|json|findings]   organisational review (ISO 27001 / ANSSI)
  ghostd cabinet build -mission M.json -sets A.json,.. -out R.md|R.html [-key K] | verify   firm-grade sealed report
  ghostd release sign|verify -sums SHA256SUMS ...         sign a release, or verify one before installing (docs/ghost/VERSIONS.md)
  ghostd selfcheck [-data DIR] [-key FILE]              check the installation before serve (exit 1: do not start)
  ghostd integrity record|verify [-data DIR] [-note T] [files...]   fingerprint the instance's files and detect later tampering (E20)
  ghostd sbom [-pretty]                                 software bill of materials (CycloneDX) of this binary (E20)

Every command takes -data DIR (default $GHOST_DATA_DIR or .ghost-dev) and,
except sign, demo and serve's own use, -sock FILE (default DIR/ghostd.sock).
`

var subcommands = map[string]bool{
	"serve": true, "mandate": true, "engines": true, "modules": true, "submit": true, "approval": true, "findings": true,
	"kill": true, "checkpoint": true, "verify": true, "demo": true, "help": true, "blue": true, "perimeter": true,
	"report": true, "coverage": true, "attack-coverage": true, "ocsf-schema": true, "idgraph": true, "attackpath": true, "idacquire": true, "web": true,
	"host-audit": true, "netmap": true, "vuln": true, "assess": true, "cve": true, "autorun": true,
	"report-verify": true, "selfcheck": true, "intel": true, "engage": true, "release": true, "confaudit": true, "orgaudit": true, "cabinet": true, "apispec": true, "vault": true, "collect": true, "integrity": true, "sbom": true, "advisories": true, "msp": true, "archaudit": true, "confimport": true, "codeaudit": true, "forensics": true, "mockaudit": true, "listen": true, "adlive": true, "decommission": true, "upgrade": true, "ha": true, "cloudlive": true, "quantum": true, "catalog": true, "pqkey": true, "agent-release": true,
}

func runCtx(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 || !subcommands[args[0]] {
		return runDemo(args, stdout, stderr)
	}
	cmd, rest := args[0], args[1:]
	switch cmd {
	case "help":
		fmt.Fprint(stdout, helpText)
		return exitOK
	case "demo":
		return runDemo(rest, stdout, stderr)
	case "serve":
		return cmdServe(ctx, rest, stdout, stderr)
	case "mandate":
		return cmdMandate(ctx, rest, stdin, stdout, stderr)
	case "engines":
		return simpleCall(ctx, "engines", ctl.OpEngines, rest, stdout, stderr)
	case "modules":
		return simpleCall(ctx, "modules", ctl.OpModules, rest, stdout, stderr)
	case "submit":
		return cmdSubmit(ctx, rest, stdin, stdout, stderr)
	case "findings":
		return cmdFindings(ctx, rest, stdin, stdout, stderr)
	case "web":
		return cmdWeb(ctx, rest, stdout, stderr)
	case "report":
		return cmdReport(rest, stdin, stdout, stderr)
	case "report-verify":
		return cmdReportVerify(rest, stdin, stdout, stderr)
	case "coverage":
		return cmdCoverage(rest, stdout, stderr)
	case "attack-coverage":
		return cmdAttackCoverage(rest, stdout, stderr)
	case "ocsf-schema":
		return cmdOCSFSchema(rest, stdout, stderr)
	case "idgraph":
		return cmdIdgraph(rest, stdin, stdout, stderr)
	case "attackpath":
		return cmdAttackpath(rest, stdin, stdout, stderr)
	case "agent-release":
		return cmdAgentRelease(rest, stdout, stderr)
	case "pqkey":
		return cmdPQKey(rest, stdout, stderr)
	case "catalog":
		return cmdCatalog(rest, stdout, stderr)
	case "quantum":
		return cmdQuantum(rest, stdout, stderr)
	case "cloudlive":
		return cmdCloudLive(ctx, rest, stdout, stderr)
	case "adlive":
		return cmdADLive(ctx, rest, stdout, stderr)
	case "idacquire":
		return cmdIdacquire(rest, stdin, stdout, stderr)
	case "host-audit":
		return cmdHostAudit(ctx, rest, stdout, stderr)
	case "netmap":
		return cmdNetmap(ctx, rest, stdout, stderr)
	case "vuln":
		return cmdVuln(rest, stdin, stdout, stderr)
	case "assess":
		return cmdAssess(ctx, rest, stdout, stderr)
	case "autorun":
		return cmdAutorun(ctx, rest, stdout, stderr)
	case "perimeter":
		return cmdPerimeter(ctx, rest, stdout, stderr)
	case "cve":
		return cmdCVE(ctx, rest, stdout, stderr)
	case "approval":
		return cmdApproval(ctx, rest, stdin, stdout, stderr)
	case "kill":
		return cmdKill(ctx, rest, stdout, stderr)
	case "checkpoint":
		return cmdCheckpoint(ctx, rest, stdout, stderr)
	case "msp":
		return cmdMSP(ctx, args[1:], stdout, stderr)
	case "archaudit":
		return cmdArchAudit(ctx, rest, stdout, stderr)
	case "blue":
		return cmdBlue(ctx, rest, stdin, stdout, stderr)
	case "selfcheck":
		return cmdSelfcheck(ctx, rest, stdout, stderr)
	case "integrity":
		return cmdIntegrity(ctx, rest, stdout, stderr)
	case "sbom":
		return cmdSBOM(ctx, rest, stdout, stderr)
	case "intel":
		return cmdIntel(ctx, rest, stdout, stderr)
	case "engage":
		return cmdEngage(ctx, rest, stdout, stderr)
	case "release":
		return cmdRelease(rest, stdout, stderr)
	case "confaudit":
		return cmdConfaudit(rest, stdout, stderr)
	case "advisories":
		return cmdAdvisories(ctx, rest, stdout, stderr)
	case "confimport":
		return cmdConfimport(rest, stdout, stderr)
	case "codeaudit":
		return cmdCodeaudit(ctx, rest, stdout, stderr)
	case "forensics":
		return cmdForensics(ctx, rest, stdout, stderr)
	case "mockaudit":
		return cmdMockaudit(ctx, rest, stdout, stderr)
	case "orgaudit":
		return cmdOrgaudit(rest, stdout, stderr)
	case "cabinet":
		return cmdCabinet(rest, stdout, stderr)
	case "apispec":
		return cmdAPISpec(rest, stdout, stderr)
	case "ha":
		return cmdHA(rest, stdout, stderr)
	case "upgrade":
		return cmdUpgrade(rest, stdout, stderr)
	case "decommission":
		return cmdDecommission(rest, stdout, stderr)
	case "vault":
		return cmdVault(rest, stdout, stderr)
	case "listen":
		return cmdListen(ctx, rest, stdout, stderr)
	case "collect":
		return cmdCollect(ctx, rest, stdout, stderr)
	default: // verify
		return cmdVerify(ctx, rest, stdout, stderr)
	}
}

// common holds the flags every client command shares.
type common struct{ data, sock *string }

func addCommon(fs *flag.FlagSet) common {
	return common{
		data: fs.String("data", envOr("GHOST_DATA_DIR", ".ghost-dev"), "data directory"),
		sock: fs.String("sock", "", "server socket `file` (default DATA/ghostd.sock)"),
	}
}

func (c common) socket() string {
	if *c.sock != "" {
		return *c.sock
	}
	return filepath.Join(*c.data, ctl.SocketFile)
}

func newFlags(name string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet("ghostd "+name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	return fs
}

func fail(stderr io.Writer, err error) int {
	fmt.Fprintln(stderr, "error:", err)
	return exitError
}

// readInput reads a bounded JSON input from a file or, for "-", stdin.
func readInput(path string, stdin io.Reader) ([]byte, error) {
	if path == "" {
		return nil, errors.New("-in is required (a file, or - for standard input)")
	}
	var r io.Reader = stdin
	if path != "-" {
		f, err := os.Open(path) // #nosec G304 -- the operator's file
		if err != nil {
			return nil, err
		}
		defer func() { _ = f.Close() }()
		r = f
	}
	b, err := io.ReadAll(io.LimitReader(r, maxInput+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxInput {
		return nil, fmt.Errorf("input larger than %d bytes", maxInput)
	}
	return b, nil
}

func printJSON(w io.Writer, raw []byte) {
	var buf bytes.Buffer
	if json.Indent(&buf, raw, "", "  ") != nil {
		buf.Reset()
		buf.Write(raw)
	}
	fmt.Fprintln(w, buf.String())
}

// call runs one operation and prints its data. A server-side refusal prints
// the data that goes with it, if any, and the reason on stderr.
func call(ctx context.Context, c common, op, as string, payload any, stdout, stderr io.Writer) (json.RawMessage, int) {
	data, err := ctl.Call(ctx, c.socket(), op, as, payload)
	var re *ctl.RemoteError
	if errors.As(err, &re) {
		if len(re.Data) > 0 {
			printJSON(stdout, re.Data)
		}
		return nil, fail(stderr, re)
	}
	if err != nil {
		return nil, fail(stderr, err)
	}
	return data, exitOK
}

func simpleCall(ctx context.Context, name, op string, args []string, stdout, stderr io.Writer) int {
	fs := newFlags(name, stderr)
	c := addCommon(fs)
	if fs.Parse(args) != nil || fs.NArg() != 0 {
		return exitUsage
	}
	data, code := call(ctx, c, op, "", nil, stdout, stderr)
	if code == exitOK {
		printJSON(stdout, data)
	}
	return code
}

func cmdServe(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := newFlags("serve", stderr)
	data := fs.String("data", envOr("GHOST_DATA_DIR", ".ghost-dev"), "data directory")
	key := fs.String("key", os.Getenv("GHOST_SIGNING_KEY_FILE"), "ledger signing key `file` (created if missing); default DATA/dev-signing.key")
	sock := fs.String("sock", "", "socket `file` (default DATA/ghostd.sock)")
	anchors := fs.String("anchors", "", "append the final signed checkpoint to this `file` (JSON Lines, for ghost-verify -anchor)")
	isol := fs.String("engine-isolation", "required", "network isolation of the engines: required (refuse to run an engine that cannot be isolated), degraded (development: fall back to a child process WITHOUT network isolation, journaled as such) or off (engines in the host process, tests only)")
	if fs.Parse(args) != nil || fs.NArg() != 0 {
		return exitUsage
	}
	if _, set := os.LookupEnv("GHOST_SIGNING_KEY"); set {
		fmt.Fprintln(stderr, "error: GHOST_SIGNING_KEY is no longer read; set GHOST_SIGNING_KEY_FILE to the key file path (never the key itself)")
		return exitUsage
	}
	keyPath := *key
	if keyPath == "" {
		keyPath = filepath.Join(*data, "dev-signing.key")
	}
	var engIso *isolation.Config
	switch *isol {
	case "required":
		engIso = &isolation.Config{}
	case "degraded":
		engIso = &isolation.Config{AllowDegraded: true}
		fmt.Fprintln(stderr, "warning: -engine-isolation=degraded: engines may run WITHOUT network isolation (development only)")
	case "off":
		fmt.Fprintln(stderr, "warning: -engine-isolation=off: engines run in the host process, not isolated (tests only)")
	default:
		fmt.Fprintf(stderr, "error: -engine-isolation: unknown value %q\n", *isol)
		return exitUsage
	}
	srv, err := ctl.NewServer(ctx, ctl.Config{
		DataDir: *data, KeyPath: keyPath, Socket: *sock, EngineIsolation: engIso,
		Warn: func(m string) { fmt.Fprintln(stderr, "warning:", m) },
	})
	if err != nil {
		return fail(stderr, err)
	}
	fmt.Fprintf(stderr, "ghostd: listening on %s (ledger %s)\n", srv.SocketPath(), srv.App().Dir)
	serveErr := srv.Serve(ctx)
	// On the way out: one last checkpoint, anchored outside GHOST if asked.
	endCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	var anchorErr error
	if cp, err := srv.App().Checkpoint(endCtx); err == nil && *anchors != "" {
		anchorErr = appendAnchor(*anchors, cp)
	}
	if err := errors.Join(serveErr, anchorErr, srv.Close(endCtx)); err != nil {
		return fail(stderr, err)
	}
	fmt.Fprintln(stdout, "ghostd: stopped, ledger closed")
	return exitOK
}

func cmdMandate(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: ghostd mandate sign|publish|list")
		return exitUsage
	}
	sub, rest := args[0], args[1:]
	fs := newFlags("mandate "+sub, stderr)
	c := addCommon(fs)
	switch sub {
	case "list":
		if fs.Parse(rest) != nil || fs.NArg() != 0 {
			return exitUsage
		}
		data, code := call(ctx, c, ctl.OpMandateList, "", nil, stdout, stderr)
		if code == exitOK {
			printJSON(stdout, data)
		}
		return code
	case "publish":
		in := fs.String("in", "", "signed mandate `file` (JSON), or - for standard input")
		as := fs.String("as", "", "who publishes (journaled)")
		if fs.Parse(rest) != nil || fs.NArg() != 0 {
			return exitUsage
		}
		raw, err := readInput(*in, stdin)
		if err != nil {
			return fail(stderr, err)
		}
		m, err := ctl.DecodeMandate(raw)
		if err != nil {
			return fail(stderr, err)
		}
		data, code := call(ctx, c, ctl.OpMandatePublish, *as, m, stdout, stderr)
		if code == exitOK {
			printJSON(stdout, data)
		}
		return code
	case "sign":
		in := fs.String("in", "", "unsigned mandate `file` (JSON), or - for standard input")
		signer := fs.String("signer", "", "signatory name (required)")
		keyID := fs.String("key-id", "", "signatory key identifier (required); the key is created under DATA/signers/")
		out := fs.String("out", "", "write the signed mandate here instead of standard output")
		if fs.Parse(rest) != nil || fs.NArg() != 0 {
			return exitUsage
		}
		raw, err := readInput(*in, stdin)
		if err != nil {
			return fail(stderr, err)
		}
		m, err := ctl.DecodeMandate(raw)
		if err != nil {
			return fail(stderr, err)
		}
		signed, err := ctl.SignMandate(*c.data, m, *signer, *keyID, time.Now().UTC())
		if err != nil {
			return fail(stderr, err)
		}
		b, err := ctl.EncodeMandate(signed)
		if err != nil {
			return fail(stderr, err)
		}
		if *out == "" {
			_, _ = stdout.Write(b)
			return exitOK
		}
		if err := os.WriteFile(*out, b, 0o600); err != nil {
			return fail(stderr, err)
		}
		fmt.Fprintf(stderr, "signed mandate written to %s; signatory key %q registered in %s\n", *out, *keyID, filepath.Join(*c.data, ctl.SignersFile))
		return exitOK
	default:
		fmt.Fprintln(stderr, "usage: ghostd mandate sign|publish|list")
		return exitUsage
	}
}

func decodeRequest(raw []byte) (ctl.RequestJSON, error) {
	var r ctl.RequestJSON
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		return r, fmt.Errorf("request: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return r, errors.New("request: unexpected data after the JSON value")
	}
	return r, nil
}

// requestFile accepts either a bare request or the answer of "submit" (which
// echoes the request under "request"), so that the output of one command can
// be fed to the next.
func requestFile(raw []byte) (ctl.RequestJSON, error) {
	var probe struct {
		Request *json.RawMessage `json:"request"`
	}
	if json.Unmarshal(raw, &probe) == nil && probe.Request != nil {
		return decodeRequest(*probe.Request)
	}
	return decodeRequest(raw)
}

func cmdSubmit(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := newFlags("submit", stderr)
	c := addCommon(fs)
	in := fs.String("in", "", "request `file` (JSON), or - for standard input")
	as := fs.String("as", "", "requester (an operator of the mandate)")
	if fs.Parse(args) != nil || fs.NArg() != 0 {
		return exitUsage
	}
	raw, err := readInput(*in, stdin)
	if err != nil {
		return fail(stderr, err)
	}
	req, err := requestFile(raw)
	if err != nil {
		return fail(stderr, err)
	}
	data, code := call(ctx, c, ctl.OpSubmit, *as, req, stdout, stderr)
	if code != exitOK {
		return code
	}
	printJSON(stdout, data)
	var res ctl.SubmitResult
	if json.Unmarshal(data, &res) != nil {
		return exitError
	}
	switch res.Status {
	case "executed":
		return exitOK
	case "denied":
		return exitDenied
	case "awaiting_approval":
		return exitApproval
	}
	return exitError
}

func cmdApproval(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	ops := map[string]string{
		"present": ctl.OpApprovalShow, "status": ctl.OpApprovalStatus, "approve": ctl.OpApprove,
		"refuse": ctl.OpRefuse, "revoke": ctl.OpRevoke,
		"sign": "", // offline: prints the signature, contacts nobody
	}
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: ghostd approval present|status|approve|refuse|revoke|sign -in REQUEST.json -as NAME")
		return exitUsage
	}
	if _, ok := ops[args[0]]; !ok {
		fmt.Fprintln(stderr, "usage: ghostd approval present|status|approve|refuse|revoke|sign -in REQUEST.json -as NAME")
		return exitUsage
	}
	fs := newFlags("approval "+args[0], stderr)
	c := addCommon(fs)
	in := fs.String("in", "", "request `file` exactly as echoed by submit, or - for standard input")
	as := fs.String("as", "", "approver (required for approve, refuse, revoke)")
	reason := fs.String("reason", "", "reason of a refusal")
	keyID := fs.String("key-id", "", "registered Ed25519 approval key ID (world.json approval_keys)")
	signature := fs.String("signature", "", "base64 Ed25519 signature over the approval message (made elsewhere, e.g. on an offline machine)")
	signingKey := fs.String("signing-key", "", "`file` holding the approver's base64 Ed25519 private key (64 bytes): signs here, post-quantum (ghostd pqkey -use approval gives the key to register)")
	classicalSig := fs.Bool("classical", false, "with -signing-key: sign with Ed25519 alone (approver registered with a classical key)")
	if fs.Parse(args[1:]) != nil || fs.NArg() != 0 {
		return exitUsage
	}
	if args[0] != "present" && args[0] != "status" && *as == "" {
		fmt.Fprintln(stderr, "error: -as is required")
		return exitUsage
	}
	raw, err := readInput(*in, stdin)
	if err != nil {
		return fail(stderr, err)
	}
	req, err := requestFile(raw)
	if err != nil {
		return fail(stderr, err)
	}
	if (*signingKey != "" || *signature != "") && args[0] != "approve" && args[0] != "sign" {
		return fail(stderr, errors.New("-signing-key and -signature are only valid with approval approve or sign"))
	}
	if args[0] == "sign" && (*signingKey == "" || *keyID == "") {
		return fail(stderr, errors.New("approval sign needs -as, -key-id and -signing-key"))
	}
	if *signingKey != "" {
		if *signature != "" {
			return fail(stderr, errors.New("use either -signing-key or -signature"))
		}
		if *keyID == "" {
			return fail(stderr, errors.New("-key-id is required with -signing-key"))
		}
		who, ok := policy.NormalizeSubject(*as)
		if !ok {
			return fail(stderr, errors.New("invalid -as identity"))
		}
		key, err := os.ReadFile(*signingKey)
		if err != nil {
			return fail(stderr, fmt.Errorf("read signing key: %w", err))
		}
		private, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(key)))
		if err != nil || len(private) != ed25519.PrivateKeySize {
			return fail(stderr, errors.New("the signing key file must hold a base64 Ed25519 private key (64 bytes)"))
		}
		action := req.Action(time.Now(), func() string { return req.ID })
		sig, err := signFor(ed25519.PrivateKey(private), labelApproval, "ghost.approval.v1", approval.ApprovalSigningMessage(who, *keyID, action.Digest()), *classicalSig)
		if err != nil {
			return fail(stderr, err)
		}
		*signature = base64.StdEncoding.EncodeToString(sig)
		if args[0] == "sign" {
			// Offline signing (an approver's machine without access to the
			// instance): only the signature is printed, to be pasted in the
			// console or given to approval approve -signature.
			fmt.Fprintln(stdout, *signature)
			return exitOK
		}
	}
	if *signature != "" {
		if _, err := base64.StdEncoding.DecodeString(*signature); err != nil {
			return fail(stderr, errors.New("-signature must be standard base64"))
		}
		if *keyID == "" {
			return fail(stderr, errors.New("-key-id is required with -signature"))
		}
	}
	data, code := call(ctx, c, ops[args[0]], *as, ctl.ApprovalRequest{Request: req, Reason: *reason, KeyID: *keyID, Signature: *signature}, stdout, stderr)
	if code == exitOK {
		printJSON(stdout, data)
	}
	return code
}

func cmdKill(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := newFlags("kill", stderr)
	c := addCommon(fs)
	scope := fs.String("scope", "", "mandate, organisation or instance")
	id := fs.String("id", "", "the mandate or organisation (not for instance)")
	as := fs.String("as", "", "who engages it: a client signatory (instance: an instance administrator)")
	lift := fs.Bool("lift", false, "lift an organisation or instance stop instead (instance administrators only; journaled)")
	if fs.Parse(args) != nil || fs.NArg() != 0 || *scope == "" || *as == "" {
		fs.Usage()
		return exitUsage
	}
	op := ctl.OpKill
	if *lift {
		op = ctl.OpKillLift
	}
	data, code := call(ctx, c, op, *as, ctl.KillRequest{Scope: *scope, ID: *id}, stdout, stderr)
	if code == exitOK {
		printJSON(stdout, data)
	}
	return code
}

func cmdCheckpoint(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := newFlags("checkpoint", stderr)
	c := addCommon(fs)
	anchors := fs.String("anchors", "", "append the checkpoint to this `file` (JSON Lines, for ghost-verify -anchor)")
	if fs.Parse(args) != nil || fs.NArg() != 0 {
		return exitUsage
	}
	data, code := call(ctx, c, ctl.OpCheckpoint, "", nil, stdout, stderr)
	if code != exitOK {
		return code
	}
	if *anchors != "" {
		var compact bytes.Buffer
		if err := json.Compact(&compact, data); err != nil {
			return fail(stderr, err)
		}
		if err := appendLine(*anchors, compact.Bytes()); err != nil {
			return fail(stderr, err)
		}
	}
	printJSON(stdout, data)
	return exitOK
}

// cmdVerify asks the running server (which checkpoints first) or, when none is
// running, reads the ledger directly. Either way it is the verification
// ghost-verify does; run that binary for anchors, dumps and proofs.
func cmdVerify(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := newFlags("verify", stderr)
	c := addCommon(fs)
	if fs.Parse(args) != nil || fs.NArg() != 0 {
		return exitUsage
	}
	data, err := ctl.Call(ctx, c.socket(), ctl.OpVerify, "", nil)
	var res ctl.VerifyResult
	switch {
	case err == nil:
		if json.Unmarshal(data, &res) != nil {
			return exitError
		}
	case errors.Is(err, ctl.ErrNoServer):
		res, err = ctl.VerifyDir(filepath.Join(*c.data, "ledger"), filepath.Join(*c.data, "ledger-pub.pem"))
		if err != nil {
			return fail(stderr, err)
		}
	default:
		return fail(stderr, err)
	}
	b, _ := json.Marshal(res)
	printJSON(stdout, b)
	if !res.Valid {
		return exitError
	}
	return exitOK
}
