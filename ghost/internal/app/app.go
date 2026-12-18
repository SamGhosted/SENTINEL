// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package app

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/approval"
	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/egress"
	"github.com/SamGhosted/SENTINEL/ghost/internal/emergency"
	"github.com/SamGhosted/SENTINEL/ghost/internal/mandate"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/oob"
	"github.com/SamGhosted/SENTINEL/ghost/internal/orchestrator"
	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
)

const (
	// LedgerSubdir is the ledger directory inside Config.DataDir.
	LedgerSubdir = "ledger"
	// PublicKeyFile is the verification key written next to the ledger, for
	// ghost-verify -key.
	PublicKeyFile = "ledger-pub.pem"
	// StateSubdir is the conventional state directory inside the data
	// directory for Config.StateDir.
	StateSubdir = "state"
	// ApprovalsFile and IssuanceFile are the journal names inside StateDir.
	ApprovalsFile = "approvals.jsonl"
	IssuanceFile  = "issuance.jsonl"
)

// Config says where the development state lives.
type Config struct {
	// DataDir holds the ledger and the public verification key (required).
	DataDir string
	// KeyPath is the ledger signing key file; created on first use. Empty
	// means an ephemeral in-memory key.
	KeyPath string
	// Stores are the decision data other than mandates, approvals and kill
	// switches, which the assembly owns (see App). Nil selects NewDemoStore.
	Stores *policy.MemStore
	// Mandates is the mandate book. Nil builds one verifying signatures with
	// MandateKeys; when neither Stores, Mandates nor MandateKeys is given, it
	// holds the signed demo mandate.
	Mandates *MandateBook
	// MandateKeys are the registered signatory keys (default: the demo key).
	MandateKeys mandate.KeyStore
	// Engines build the engines, each given the egress controller it must
	// use for all its traffic.
	Engines []EngineFactory
	// InstanceAdmins may engage the instance-wide kill switch. None by
	// default: nobody can.
	InstanceAdmins []string
	// Verifier checks approval signatures. When nil and ApproverKeys is set,
	// a real Ed25519 verifier (approval.KeyedVerifier) is built from the keys.
	// When both are nil, the development verifier is used: unsigned approvals
	// up to L3, none for L4 and L5, which need a strong signature (§7).
	// App.UnsignedApprovals reports whether the development verifier is in use.
	Verifier approval.SignatureVerifier
	// ApproverKeys are the approvers' registered signing keys, used to build
	// the strong verifier when Verifier is nil. Nil leaves the development
	// verifier in place (L4/L5 refused).
	ApproverKeys approval.KeyRegistry
	// Dialer is the base dialer of the egress controller.
	Dialer net.Dialer
	// Resolver and Clock default to the demo resolver and the system clock.
	Resolver policy.Resolver
	Clock    policy.Clock
	// Durations are the administrator's expiry durations (D17), given to the
	// decision point and the approval service. Zero value = ceilings; out of
	// bounds is refused by New.
	Durations policy.Durations
	// SegmentSize is passed to the ledger (entries per segment file); zero
	// keeps the audit default.
	SegmentSize int
	// StateDir, when set, holds the durable approval and token-issuance
	// journals (StateSubdir files): the state survives a restart and is
	// re-verified at start, a damaged journal refusing the start. Empty keeps
	// both in memory (tests).
	StateDir string
	// EmergencyDir holds the local emergency journal (package emergency):
	// the stops the ledger could not record. Default DataDir/emergency;
	// another disk than the ledger's is better.
	EmergencyDir string
	// OOB turns on the per-instance out-of-band collector (D61/D62). Off by
	// default (empty Domain).
	OOB OOBConfig
	// CredentialResolver, when set, resolves one credential header for a
	// request (authenticated technique, D61/D62, L5 preproduction). It is
	// injected into every engine that accepts one; the resolver itself must
	// enforce that a credential is produced only for an authorized, declared
	// asset (the broker's scope). Nil: no authenticated technique.
	CredentialResolver func(req model.ActionRequest) (name, value string, ok bool)
}

// OOBConfig configures the per-instance out-of-band collector (the receiver
// that confirms a blind interaction, docs/ghost/COLLECTEUR-HORS-BANDE.md). It
// is off unless Domain is set. When on, New creates one shared registry sealed
// to the ledger, injects its witness minter into every engine that accepts one
// (so Plan auto-mints a witness per request) and wires the orchestrator to
// correlate interactions after each execution. The DNS and HTTP receivers are
// started only for the addresses given; a listener that cannot open fails the
// start (fail closed: a collector asked for must actually listen).
type OOBConfig struct {
	// Domain is the instance witness domain, e.g. "oob.inst.example". Empty
	// disables the collector entirely.
	Domain string
	// DNSAddr is the UDP address the DNS receiver binds, e.g. ":53". Empty
	// starts no DNS listener.
	DNSAddr string
	// HTTPAddr is the TCP address the HTTP receiver binds, e.g. ":80". Empty
	// starts no HTTP listener.
	HTTPAddr string
	// HTTPS makes the HTTP receiver answer as https (behind TLS termination).
	HTTPS bool
	// TTL is the witness lifetime; zero uses the collector default.
	TTL time.Duration
}

// EmergencySubdir is the default emergency journal directory in DataDir.
const EmergencySubdir = "emergency"

// EngineFactory builds an engine bound to the egress controller.
type EngineFactory func(*egress.Controller) orchestrator.Engine

// App is the assembled GHOST core. Every component shares the same stores:
// the mandate book (read by the decision point, orchestrator, egress
// controller and approval service), the approval store (approvals, refusals,
// kill switches, execution starts) and the one ledger. Nothing here holds a
// second copy of any of them.
type App struct {
	Engine       *policy.Engine
	Orchestrator *orchestrator.Orchestrator
	Approvals    *approval.Service
	Egress       *egress.Controller
	Ledger       *audit.FileLedger
	Stores       *policy.MemStore // assets, proofs, operators, techniques, issuances
	Mandates     *MandateBook
	ApprovalData approval.Data // approvals, kill switches, execution state
	PubPath      string        // public key PEM for ghost-verify
	admins       map[string]bool
	Dir          string // ledger directory
	// UnsignedApprovals is true when approvals are not strongly
	// authenticated (no Verifier configured).
	UnsignedApprovals bool
	// Emergency is the local emergency journal; EmergencyAtStart lists the
	// records it held at start that were not in the ledger yet (reconciled
	// at start when possible): the stops they record stay in force.
	Emergency        *emergency.Journal
	EmergencyAtStart []emergency.Record
	// OOB is the shared out-of-band collector registry when OOBConfig.Domain
	// is set, else nil. Its listeners (if any) are released by Close.
	OOB *oob.Registry

	closers []io.Closer // durable stores, released by Close
}

// witnessFuncSetter is implemented by engines that accept an out-of-band
// witness minter (e.g. webactive). The function type is identical across
// packages, so the assembly wires the shared collector without importing the
// engine.
type witnessFuncSetter interface {
	SetWitnessFunc(func(mandateID, requestID string) (host string, err error))
}

// credentialResolverSetter is implemented by engines (via the isolation
// wrapper) that accept a parent-side credential resolver for an authenticated
// technique.
type credentialResolverSetter interface {
	SetCredentialResolver(func(req model.ActionRequest) (name, value string, ok bool))
}

type systemClock struct{}

func (systemClock) Now() time.Time { return time.Now().UTC() }

// New opens the file ledger signed by the development key and injects it in
// a new policy.Engine. The token signing key is distinct from the ledger key
// and lives only in memory.
func New(cfg Config) (*App, error) {
	if cfg.DataDir == "" {
		return nil, errors.New("app: DataDir is required")
	}
	priv, _, err := LoadOrCreateKey(cfg.KeyPath)
	if err != nil {
		return nil, err
	}
	signer, err := audit.NewEd25519Signer(priv)
	if err != nil {
		return nil, err
	}
	// The ledger is signed post-quantum (Ed25519 + ML-DSA-65, P9): the
	// hybrid key is derived from the instance key; checkpoints signed
	// before the migration stay verifiable with the Ed25519 key.
	hk, err := audit.HybridFromEd25519(priv)
	if err != nil {
		return nil, err
	}
	hsigner := audit.NewHybridSigner(hk)
	pemPub, err := audit.MarshalPublicKeyPEM(signer.Public())
	if err != nil {
		return nil, err
	}
	pemPub = append(pemPub, audit.MarshalHybridPublicKeyPEM(hsigner.Public())...)
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return nil, err
	}
	dir := filepath.Join(cfg.DataDir, LedgerSubdir)
	ledger, err := audit.OpenFileLedger(dir, audit.Options{Signer: hsigner, VerifyKeys: []ed25519.PublicKey{signer.Public()}, SegmentSize: cfg.SegmentSize})
	if err != nil {
		return nil, err
	}
	// Only once the ledger accepted this key: a run with the wrong key must
	// not overwrite the key that verifies the existing history.
	pubPath := filepath.Join(cfg.DataDir, PublicKeyFile)
	if err := writeFileAtomic(pubPath, pemPub, 0o644); err != nil {
		_ = ledger.Close()
		return nil, err
	}
	// The emergency journal is verified at start: a journal altered by
	// someone refuses the start (its file is kept for the investigation).
	emDir := cfg.EmergencyDir
	if emDir == "" {
		emDir = filepath.Join(cfg.DataDir, EmergencySubdir)
	}
	// Emergency records are signed with the hybrid key under their own
	// context; the old Ed25519 key still verifies earlier records.
	emSigner := audit.NewHybridSignerContext(hk, emergency.Context)
	emj, err := emergency.Open(emDir, emSigner, []ed25519.PublicKey{signer.Public(), emSigner.PublicKeyBytes()})
	if err == nil {
		err = emj.Verify()
	}
	if err != nil {
		_ = ledger.Close()
		return nil, fmt.Errorf("app: emergency journal: %w (move it aside, keep it for the investigation, then restart)", err)
	}
	atStart := emj.Pending()
	ledgerAppend := func(ctx context.Context, ev audit.Event) error {
		_, err := ledger.Append(ctx, ev)
		return err
	}
	if len(atStart) > 0 {
		// Best effort: what cannot be reconciled now is retried later.
		_, _ = emj.Reconcile(context.Background(), ledgerAppend, time.Now().UTC())
	}

	clock, resolver, stores := cfg.Clock, cfg.Resolver, cfg.Stores
	if clock == nil {
		clock = systemClock{}
	}
	if resolver == nil {
		resolver = DemoResolver()
	}
	if stores == nil {
		stores = NewDemoStore(clock.Now())
	}
	_, tokenKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	// Tokens are signed post-quantum (P9 A5): the egress controller and
	// the orchestrator verify with the hybrid public key.
	tokenPub, err := policy.TokenPublicKey(tokenKey)
	if err != nil {
		_ = ledger.Close()
		return nil, err
	}
	var closers []io.Closer
	fail := func(err error) (*App, error) {
		for _, c := range closers {
			_ = c.Close()
		}
		_ = ledger.Close()
		return nil, err
	}

	book := cfg.Mandates
	if book == nil {
		switch {
		case cfg.MandateKeys != nil:
			book, err = NewMandateBook(cfg.MandateKeys)
		case cfg.Stores == nil:
			book, err = newDemoBook(context.Background(), clock.Now())
		default:
			return fail(errors.New("app: Mandates or MandateKeys is required with custom Stores"))
		}
		if err != nil {
			return fail(fmt.Errorf("app: mandate book: %w", err))
		}
	}
	adminSet := map[string]bool{}
	for _, a := range cfg.InstanceAdmins {
		n, ok := policy.NormalizeSubject(a)
		if !ok {
			return fail(errors.New("app: invalid instance administrator identity"))
		}
		adminSet[n] = true
	}
	verifier := cfg.Verifier
	if verifier == nil {
		if cfg.ApproverKeys != nil {
			v, err := approval.NewKeyedVerifier(cfg.ApproverKeys, model.L4)
			if err != nil {
				return fail(fmt.Errorf("app: approval verifier: %w", err))
			}
			verifier = v
		} else {
			verifier = unsignedUpToL3{}
		}
	}
	var data approval.Data = approval.NewMemStore()
	var issuances policy.IssuanceStore = stores
	if cfg.StateDir != "" {
		fs, err := approval.OpenFileStore(filepath.Join(cfg.StateDir, ApprovalsFile))
		if err != nil {
			return fail(err)
		}
		closers = append(closers, fs)
		is, err := policy.OpenFileIssuanceStore(filepath.Join(cfg.StateDir, IssuanceFile))
		if err != nil {
			return fail(err)
		}
		closers = append(closers, is)
		data, issuances = fs, is
	}
	// Kill switches are engaged through the approval service, in data. The
	// decision data store has its own (policy.MemStore.SetKillSwitch): every
	// reader honours both, so neither can be set and silently ignored.
	kill := anyKillSwitch{data, stores}

	eng, err := policy.New(policy.Config{
		Mandates: book, Assets: stores, Approvals: data, Approvers: stores, Operators: stores,
		Techniques: stores, Deconfliction: stores, Campaigns: stores, Presence: stores, Candidates: stores, KillSwitch: kill, Issuances: issuances,
		Resolver: resolver, Clock: clock, Ledger: ledger, SigningKey: tokenKey, Durations: cfg.Durations,
	})
	if err != nil {
		return fail(fmt.Errorf("app: build decision point: %w", err))
	}
	svc, err := approval.New(approval.Config{
		Mandates: book, Approvers: stores, Store: data, Kill: killStore{kill, data}, Suspender: book,
		Authority: killAuthority{approvers: stores, mandates: book, admins: adminSet},
		Execution: data, Verifier: verifier, Clock: clock, Ledger: ledger, Durations: cfg.Durations,
		Emergency: emj,
	})
	if err != nil {
		return fail(fmt.Errorf("app: build approval service: %w", err))
	}
	ctl, err := egress.New(egress.Config{
		PublicKey: tokenPub, Clock: clock, Dialer: cfg.Dialer,
		Journal: func(ctx context.Context, ev audit.Event) error {
			_, err := ledger.Append(ctx, ev)
			return err
		},
		KillSwitch: kill, Mandates: book,
	})
	if err != nil {
		return fail(fmt.Errorf("app: build egress controller: %w", err))
	}
	engines := make([]orchestrator.Engine, 0, len(cfg.Engines))
	for _, f := range cfg.Engines {
		if f == nil {
			return fail(errors.New("app: nil engine factory"))
		}
		engines = append(engines, f(ctl))
	}

	// Authenticated technique (opt-in): inject the credential resolver into
	// every engine that accepts one. The resolved header is applied at
	// execution; the engine never retains it.
	if cfg.CredentialResolver != nil {
		for _, e := range engines {
			if s, ok := e.(credentialResolverSetter); ok {
				s.SetCredentialResolver(cfg.CredentialResolver)
			}
		}
	}

	// Out-of-band collector (opt-in). One shared registry, sealed to the
	// ledger, feeds both the witness minter injected into the engines and the
	// orchestrator's interaction confirmer, so a blind interaction correlates
	// to the request that planted the witness.
	var oobReg *oob.Registry
	var collector orchestrator.InteractionConfirmer
	if cfg.OOB.Domain != "" {
		oobReg = oob.NewRegistry(func() time.Time { return clock.Now() })
		oobReg.SetSealer(oob.NewLedgerSealer(ledger, "oob-collector"))
		minter := &oob.WitnessSource{Reg: oobReg, Domain: cfg.OOB.Domain, TTL: cfg.OOB.TTL}
		for _, e := range engines {
			if s, ok := e.(witnessFuncSetter); ok {
				s.SetWitnessFunc(minter.MintWitness)
			}
		}
		collector = oob.NewConfirmer(oobReg)
		c, err := startOOBListeners(cfg.OOB, oobReg)
		if err != nil {
			return fail(fmt.Errorf("app: start out-of-band collector: %w", err))
		}
		closers = append(closers, c...)
	}

	// Egress and Started are mandatory: an engine cannot run unless its
	// token is retired from the egress controller at the end of the
	// execution and its start is recorded for the approval service.
	orch, err := orchestrator.New(orchestrator.Config{
		PDP: eng, Ledger: ledger, Mandate: book, Kill: kill, Clock: clock, TokenKey: tokenPub,
		Egress: ctl, Started: data, RequireGuards: true, Collector: collector,
	}, engines...)
	if err != nil {
		return fail(fmt.Errorf("app: build orchestrator: %w", err))
	}
	return &App{
		Engine: eng, Orchestrator: orch, Approvals: svc, Egress: ctl, Ledger: ledger, Stores: stores,
		Mandates: book, ApprovalData: data, PubPath: pubPath, Dir: dir,
		UnsignedApprovals: cfg.Verifier == nil && cfg.ApproverKeys == nil, closers: closers,
		Emergency: emj, EmergencyAtStart: atStart, OOB: oobReg, admins: adminSet,
	}, nil
}

// startOOBListeners opens the DNS and HTTP receivers for the addresses given
// in cfg and returns closers that stop them. An address that cannot be opened
// is an error (fail closed). With no address given it starts nothing and the
// collector still records interactions driven in-process (e.g. in tests).
func startOOBListeners(cfg OOBConfig, reg *oob.Registry) ([]io.Closer, error) {
	var closers []io.Closer
	stop := func() {
		for _, c := range closers {
			_ = c.Close()
		}
	}
	if cfg.HTTPAddr != "" {
		// The receiver faces the Internet: slow or idle clients are cut off.
		srv := &http.Server{Addr: cfg.HTTPAddr, Handler: oob.NewHTTPReceiver(reg, cfg.Domain, cfg.HTTPS),
			ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second,
			IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10}
		ln, err := net.Listen("tcp", cfg.HTTPAddr)
		if err != nil {
			stop()
			return nil, fmt.Errorf("http receiver on %q: %w", cfg.HTTPAddr, err)
		}
		go func() { _ = srv.Serve(ln) }()
		closers = append(closers, srv)
	}
	if cfg.DNSAddr != "" {
		pc, err := net.ListenPacket("udp", cfg.DNSAddr)
		if err != nil {
			stop()
			return nil, fmt.Errorf("dns receiver on %q: %w", cfg.DNSAddr, err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		recv := oob.NewDNSReceiver(reg, cfg.Domain)
		go func() { _ = recv.ServeDNS(ctx, pc) }()
		closers = append(closers, closerFunc(func() error { cancel(); return pc.Close() }))
	}
	return closers, nil
}

// closerFunc adapts a function to io.Closer.
type closerFunc func() error

func (f closerFunc) Close() error { return f() }

// unsignedUpToL3 is the development approval verifier: approval.AcceptUnsigned
// up to L3, a refusal for L4 and L5 (fail closed until a FIDO2 / passkey
// verifier exists).
type unsignedUpToL3 struct{}

func (unsignedUpToL3) VerifyApproval(ctx context.Context, a model.Approval, req model.ActionRequest) error {
	if req.Level >= model.L4 {
		return errors.New("app: L4 and L5 approvals need a strong signature verifier")
	}
	return approval.AcceptUnsigned{}.VerifyApproval(ctx, a, req)
}

// IsInstanceAdmin tells whether subject (normalized) is an administrator of
// the instance (Config.InstanceAdmins): the only ones who may lift a stop.
func (a *App) IsInstanceAdmin(subject string) bool { return a.admins[subject] }

// anyKillSwitch is engaged when any of its stores is; a read error fails
// closed (every reader refuses on error).
type anyKillSwitch []policy.KillSwitch

func (ks anyKillSwitch) Engaged(ctx context.Context, orgID string) (bool, error) {
	for _, k := range ks {
		if on, err := k.Engaged(ctx, orgID); err != nil || on {
			return on, err
		}
	}
	return false, nil
}

// killStore engages in the approval store and reads like every other
// component (anyKillSwitch).
type killStore struct {
	anyKillSwitch
	to approval.Data
}

func (k killStore) Engage(ctx context.Context, orgID string) error { return k.to.Engage(ctx, orgID) }

// Decide submits req to the decision point; the decision is journaled before
// it is returned.
func (a *App) Decide(ctx context.Context, req model.ActionRequest) (model.Decision, error) {
	return a.Engine.Decide(ctx, req)
}

// Submit takes a request through the whole path: orchestrator, decision
// point, journal, approval check, token, egress controller, execution.
func (a *App) Submit(ctx context.Context, req model.ActionRequest) (orchestrator.Outcome, error) {
	return a.Orchestrator.Submit(ctx, req)
}

// IssueToken turns an allow decision into an execution token; the issuance
// (or its refusal) is journaled before anything is returned.
func (a *App) IssueToken(ctx context.Context, req model.ActionRequest, d model.Decision) (model.ExecutionToken, error) {
	return a.Engine.IssueToken(ctx, req, d)
}

// Checkpoint signs the entries recorded since the previous checkpoint. The
// result is meant to be anchored outside GHOST (§6.2).
func (a *App) Checkpoint(ctx context.Context) (audit.Checkpoint, error) {
	return a.Ledger.Checkpoint(ctx)
}

// Close signs a final checkpoint over the pending entries, then releases the
// ledger. Having nothing new to sign is not an error.
func (a *App) Close(ctx context.Context) error {
	a.Egress.Halt() // no traffic outlives the ledger
	_, cpErr := a.Ledger.Checkpoint(ctx)
	if errors.Is(cpErr, audit.ErrNothingToCheckpoint) {
		cpErr = nil
	}
	errs := []error{cpErr, a.Ledger.Close()}
	for _, c := range a.closers {
		errs = append(errs, c.Close())
	}
	return errors.Join(errs...)
}

// writeFileAtomic writes data to a temporary file in the same directory and
// renames it over path: a symlink planted at path is replaced, not followed,
// and a reader never sees a partial file.
func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() { _ = os.Remove(tmp) }() // no-op after a successful rename
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Chmod(perm); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
