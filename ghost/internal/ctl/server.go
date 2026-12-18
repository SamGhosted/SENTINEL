// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package ctl

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/capacity"
	"github.com/SamGhosted/SENTINEL/ghost/internal/upgrade"
	"io"
	"net"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/app"
	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/cases"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/hunt"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/improve"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/investigate"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/metrics"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/notify"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/queue"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/respond"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/store"
	"github.com/SamGhosted/SENTINEL/ghost/internal/egress"
	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
	"github.com/SamGhosted/SENTINEL/ghost/internal/isolation"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/modules"
	"github.com/SamGhosted/SENTINEL/ghost/internal/modules/blue"
	"github.com/SamGhosted/SENTINEL/ghost/internal/modules/red"
	"github.com/SamGhosted/SENTINEL/ghost/internal/orchestrator"
	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
	"github.com/SamGhosted/SENTINEL/ghost/internal/remediation"
)

const (
	actor = "ghost.ctl"

	maxRequestBytes  = 2 << 20
	maxResponseBytes = 16 << 20
	connIdle         = 30 * time.Second
)

// Operation names of the protocol.
const (
	OpPing           = "ping"
	OpEngines        = "engines"
	OpModules        = "modules"
	OpMandateList    = "mandate.list"
	OpMandatePublish = "mandate.publish"
	OpSubmit         = "submit"
	OpApprovalShow   = "approval.present"
	OpApprovalStatus = "approval.status"
	OpApprove        = "approval.approve"
	OpRefuse         = "approval.refuse"
	OpRevoke         = "approval.revoke"
	OpKill           = "kill"
	OpKillLift       = "kill.lift"
	OpCheckpoint     = "checkpoint"
	OpVerify         = "verify"
)

// Envelope is one request of the protocol (one JSON object per line).
type Envelope struct {
	Op   string          `json:"op"`
	As   string          `json:"as,omitempty"` // declared identity (local, not authenticated)
	Data json.RawMessage `json:"data,omitempty"`
}

// Response is the answer: Data is set on success and may accompany an error.
type Response struct {
	OK    bool            `json:"ok"`
	Error string          `json:"error,omitempty"`
	Data  json.RawMessage `json:"data,omitempty"`
}

// Config configures a Server.
type Config struct {
	// DataDir holds the ledger, the state files and the socket.
	DataDir string
	// KeyPath is the ledger signing key file (created on first use). Empty
	// means an ephemeral in-memory key.
	KeyPath string
	// Socket overrides DataDir/ghostd.sock.
	Socket string
	// Clock defaults to the system clock.
	Clock policy.Clock
	// Warn receives non-fatal start-up notices (never secrets).
	Warn func(string)
	// Getenv reads the environment (the blue connectors, palier D2);
	// defaults to os.Getenv.
	Getenv func(string) string
	// EngineIsolation, when set, runs the red engines in isolated child
	// processes without network access of their own (ISOLATION.md). The
	// program must call isolation.MaybeRunChild(red.ChildRegistry()) first
	// thing. Nil keeps them in the host process.
	EngineIsolation *isolation.Config
}

// Server drives the assembled GHOST core for one operator.
type Server struct {
	cfg Config
	// localSubjects binds Linux peer UIDs of the control socket to GHOST
	// subjects (world.json local_users). Empty: -as is declared, not
	// authenticated. socketGroupID opens the socket to that group (0660).
	localSubjects map[uint32]string
	// delegates: Linux UID of a GHOST console -> subjects it may act for
	// (world.json console_delegates).
	delegates     map[uint32]map[string]bool
	socketGroupID *uint32
	app           *app.App
	keys          *SignerStore
	engines       []EngineJSON
	// Module boundary (D21): enabled set, engine ownership, and the
	// availability of each enabled module (nil error = available).
	mods        modules.Set
	registry    modules.Registry
	modState    map[modules.Name]error
	adapters    map[string]adapter // findings adapters of the enabled modules
	blue        *blue.Monitor      // monitoring base, set when the blue module runs
	capTracker  *capacity.Tracker  // capability probes (B40), nil when none
	capProbes   []capacity.Probe
	capPeriod   time.Duration
	capChannels []notify.Channel           // report delivery (B40)
	tickets     remediation.TicketSystem   // ITSM of incidents (B22), nil when none
	guard       *respond.Guard             // emergency stop of the responses
	respSet     *respond.Settings          // validated response choices, nil when none
	simulated   *respond.SimulatedExecutor // set when the administrator chose it
	apiExecutor bool                       // the enforcement APIs are configured (D5)
	// blueAdmins may lift the emergency stop of the responses.
	blueAdmins map[string]bool
	// assessments records the red module's executions, for the blue
	// module's deconfliction (C4); investigator reads the blue state.
	store        *store.Store      // durable event store (D1); nil when disabled
	connectors   []*connector      // blue source connectors (D2), started by Serve
	intel        intelState        // indicator lists in use (D3)
	hunts        *hunt.Book        // hypotheses (D4); nil when blue is off
	cases        *cases.Book       // investigation cases (D6); nil when blue is off
	improve      *improve.Book     // verdicts, exercises, scenarios (D7); nil when blue is off
	notifier     *notify.Notifier  // alert notifications (D8); nil without routes
	series       *metrics.Store    // time series of the network operations view (E4); nil when blue is off
	oncall       *notify.Escalator // on-call escalation (E9); nil without a rota
	queue        *queue.Book       // analysts' queue (E17), opened on first use
	queueOnce    sync.Once
	queueErr     error
	grants       grantBook                  // experts' time-limited access (E17)
	analysts     map[string]map[string]bool // identity -> readable organizations (D8); nil: no restriction
	connWG       sync.WaitGroup
	sweeps       sweepBook   // complete port sweeps (C11)
	health       *healthBook // sources' health counters (A4); nil when blue is off
	assessments  *investigate.Assessments
	investigator *investigate.Investigator
	clock        policy.Clock

	// op serialises "verify" (exclusive) with every other operation (shared):
	// the ledger is checkpointed and read while nothing is appended. "kill"
	// and "ping" take no lock: a stop must never wait (a verify racing a stop
	// may then report the ledger's tail as being written, never hide it).
	op sync.RWMutex

	mu        sync.Mutex      // published, stopped
	published []string        // mandate IDs, in publication order
	stopped   map[string]bool // mandates with an engaged or recorded stop
}

type sysClock struct{}

func (sysClock) Now() time.Time { return time.Now().UTC() }

// NewServer assembles the core: the passive, cbom and discovery engines are registered in
// the decision point's technique catalog and built with the egress controller,
// then the persisted mandates and kill switches are restored.
func NewServer(ctx context.Context, cfg Config) (*Server, error) {
	if cfg.DataDir == "" {
		return nil, errors.New("ctl: DataDir is required")
	}
	clock := cfg.Clock
	if clock == nil {
		clock = sysClock{}
	}
	warn := cfg.Warn
	if warn == nil {
		warn = func(string) {}
	}
	if err := checkPrivate(cfg.DataDir, true); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("ctl: data directory: %w", err)
	}
	if err := upgrade.Check(cfg.DataDir); err != nil {
		return nil, err
	}
	world, err := LoadWorld(filepath.Join(cfg.DataDir, WorldFile))
	if err != nil {
		return nil, err
	}
	if _, err := os.Stat(filepath.Join(cfg.DataDir, WorldFile)); errors.Is(err, os.ErrNotExist) {
		warn("no " + WorldFile + " in the data directory: no asset is in scope, every request will be refused")
	}
	localSubjects := make(map[uint32]string, len(world.LocalUsers))
	for _, u := range world.LocalUsers {
		subject, _ := policy.NormalizeSubject(u.Subject) // validated by world.check
		localSubjects[u.UID] = subject
	}
	delegates := make(map[uint32]map[string]bool, len(world.ConsoleDelegates))
	for _, d := range world.ConsoleDelegates {
		set := map[string]bool{}
		for _, sub := range d.Subjects {
			n, _ := policy.NormalizeSubject(sub) // validated by world.check
			set[n] = true
		}
		delegates[d.UID] = set
	}
	keys, err := OpenSigners(filepath.Join(cfg.DataDir, SignersFile))
	if err != nil {
		return nil, err
	}
	stores := policy.NewMemStore()
	if err := world.Apply(stores, clock.Now()); err != nil {
		return nil, err
	}
	// Techniques are declared to the decision point, which checks the levels
	// itself (§8). Only enabled and available modules contribute engines,
	// techniques and findings adapters (D21). Ownership is recorded for every
	// module so that a request for a disabled module is attributed to it and
	// refused, not just unknown.
	mods, err := modules.Parse(world.Modules)
	if err != nil {
		return nil, fmt.Errorf("ctl: %w", err)
	}
	// The response engine of the blue module shares the emergency stop
	// with the responder; its ledger writer is set once the ledger is open.
	guard := respond.NewGuard(nil, clock)
	// The administrator's response choices are validated before any engine
	// is built: the response engine applies only what they enable (fail
	// closed at start-up on an invalid playbook).
	var respSettings *respond.Settings
	if world.Blue != nil && mods.Has(modules.Blue) {
		if respSettings, err = world.Blue.responseSettings(); err != nil {
			return nil, err
		}
	}
	var simulated *respond.SimulatedExecutor
	if respSettings != nil && respSettings.Executor == respond.ExecutorSimulated {
		simulated = respond.NewSimulatedExecutor(clock)
	}
	// The enforcement APIs (palier D5): their tokens come from the
	// environment; a missing token or CA file refuses the start.
	var apiCfg *respond.APIConfig
	if respSettings != nil && respSettings.Executor == respond.ExecutorAPI {
		getenv := cfg.Getenv
		if getenv == nil {
			getenv = os.Getenv
		}
		c := respond.APIConfig{Settings: *respSettings, Tokens: map[respond.Action]string{}, Clock: clock}
		c.TokenFiles = map[respond.Action]string{}
		for a := range respSettings.Endpoints {
			c.Tokens[a] = getenv(respond.TokenEnv(a))
			c.TokenFiles[a] = getenv(respond.TokenFileEnv(a))
		}
		check := c
		check.Egress = respond.EgressOpener(nil)
		if _, err := respond.NewAPIExecutor(check); err != nil {
			return nil, fmt.Errorf("ctl: blue response executor: %w", err)
		}
		apiCfg = &c
	}
	blueMod := blue.Module{Response: blue.ResponseWiring{Guard: guard, Settings: respSettings, Executor: func(ec *egress.Controller) respond.Executor {
		if simulated != nil {
			return simulated // records orders, reaches no system
		}
		if apiCfg != nil && ec != nil {
			c := *apiCfg
			c.Egress = respond.EgressOpener(ec) // every call through the token's egress
			if x, err := respond.NewAPIExecutor(c); err == nil {
				return x
			}
		}
		return respond.NoExecutor{}
	}}}
	all := []modules.Module{red.Module{Isolation: cfg.EngineIsolation}, blueMod}
	registry, err := modules.NewRegistry(all...)
	if err != nil {
		return nil, fmt.Errorf("ctl: %w", err)
	}
	modState := map[modules.Name]error{}
	var factories []app.EngineFactory
	adapters := map[string]adapter{}
	for _, m := range all {
		if !mods.Has(m.Name()) {
			continue
		}
		modState[m.Name()] = m.Activate()
		if modState[m.Name()] != nil {
			warn(fmt.Sprintf("module %s is enabled but %v: its requests are refused", m.Name(), modState[m.Name()]))
			continue
		}
		em, ok := m.(engineModule)
		if !ok {
			continue
		}
		em.Register(stores)
		factories = append(factories, em.Factories()...)
		for e, f := range em.Findings() {
			adapters[e] = f
		}
	}

	s := &Server{cfg: cfg, localSubjects: localSubjects, delegates: delegates, socketGroupID: world.SocketGroupID, keys: keys, clock: clock, stopped: map[string]bool{}, engines: []EngineJSON{},
		mods: mods, registry: registry, modState: modState, adapters: adapters, guard: guard, simulated: simulated, respSet: respSettings, apiExecutor: apiCfg != nil,
		assessments: investigate.NewAssessments(0)}
	guard.SetJournal(s.blueJournal)
	capture := func(f app.EngineFactory) app.EngineFactory {
		return func(c *egress.Controller) orchestrator.Engine {
			e := f(c)
			s.engines = append(s.engines, engineOf(e.Describe(), stores))
			return e
		}
	}
	approvalKeys, err := world.ApprovalKeyRegistry()
	if err != nil {
		return nil, err
	}
	acfg := app.Config{
		DataDir: cfg.DataDir, KeyPath: cfg.KeyPath, Stores: stores, MandateKeys: keys,
		StateDir:       filepath.Join(cfg.DataDir, app.StateSubdir),
		Engines:        captureAll(factories, capture),
		InstanceAdmins: world.InstanceAdmins, Durations: world.Durations(), Resolver: newResolver(world.Resolve), Clock: clock,
	}
	if len(world.ApprovalKeys) > 0 {
		// Signed approvals: L4 and L5 become possible, each approval
		// verified against the approver's registered Ed25519 key.
		acfg.ApproverKeys = approvalKeys
	}
	if world.OOB != nil {
		// Out-of-band collector (opt-in): one shared registry feeds the
		// witness minter injected into the engines and the orchestrator's
		// interaction confirmer. The receivers listen only on the addresses
		// given; a listener that cannot open fails the start (fail closed).
		acfg.OOB = app.OOBConfig{
			Domain: world.OOB.Domain, DNSAddr: world.OOB.DNSAddr, HTTPAddr: world.OOB.HTTPAddr,
			HTTPS: world.OOB.HTTPS, TTL: time.Duration(world.OOB.TTLMinutes) * time.Minute,
		}
	}
	a, err := app.New(acfg)
	if err != nil {
		return nil, err
	}
	s.app = a
	// A stop of the responses that only the emergency journal held when the
	// instance stopped stays in force: a restart never lifts it.
	guard.SetEmergency(a.Emergency)
	for _, r := range a.EmergencyAtStart {
		if r.Kind == respond.JournalHalted {
			guard.Restore(r.Data["by"], r.Data["reason"], r.Time)
		}
	}
	if n := len(a.EmergencyAtStart); n > 0 {
		warn(fmt.Sprintf("%d record(s) of the emergency journal were not in the ledger at start (stops engaged while it was down); %d still to reconcile", n, a.Emergency.PendingCount()))
	}
	sort.Slice(s.engines, func(i, j int) bool { return s.engines[i].Name < s.engines[j].Name })
	// Every engine the instance runs must belong to an enabled, available
	// module: the grid keys on the engine name, so a stray engine would
	// escape it. Fail closed at start-up rather than at request time.
	if err := checkAttribution(s.engines, registry, mods, modState); err != nil {
		_ = a.Close(ctx)
		return nil, fmt.Errorf("ctl: %w", err)
	}
	// The engines' isolation policy is a property of the instance: it goes in
	// the ledger, so that engines that ran without network isolation
	// ("degraded" or "off") can never pass for isolated ones.
	isoPolicy := "off"
	if cfg.EngineIsolation != nil {
		isoPolicy = "required"
		if cfg.EngineIsolation.AllowDegraded {
			isoPolicy = "degraded"
		}
	}
	if err := s.journal(ctx, "isolation.policy", "", "", "ghost.isolation", map[string]string{"engine_isolation": isoPolicy}); err != nil {
		_ = a.Close(ctx)
		return nil, fmt.Errorf("ctl: journaling the isolation policy: %w", err)
	}
	if len(localSubjects) == 0 {
		// The identity of every operation (-as) is declared by the client and
		// taken as is: the socket (mode 0600) is the only barrier.
		warn("identities given with -as are declared, not authenticated: whoever can use the socket (its owner) can act as any operator, approver, signatory or administrator; configure world.json local_users and socket_group_id (Linux) to bind them to system accounts")
	} else {
		warn("identities are bound to the Linux accounts of world.json local_users (kernel peer credentials): -as must match the caller's account")
	}
	if a.UnsignedApprovals {
		warn("approvals are not strongly authenticated (development): L4 and L5 are refused")
	}
	if err := s.restore(ctx, warn); err != nil {
		_ = a.Close(ctx)
		return nil, err
	}
	if err := s.startBlue(ctx, world, warn); err != nil {
		_ = a.Close(ctx)
		return nil, err
	}
	if err := s.loadConnectors(warn); err != nil {
		_ = s.Close(ctx)
		return nil, err
	}
	return s, nil
}

func captureAll(fs []app.EngineFactory, capture func(app.EngineFactory) app.EngineFactory) []app.EngineFactory {
	out := make([]app.EngineFactory, 0, len(fs))
	for _, f := range fs {
		out = append(out, capture(f))
	}
	return out
}

// ModuleJSON is the state of one module for "modules".
type ModuleJSON struct {
	Name      string `json:"name"`
	Enabled   bool   `json:"enabled"`
	Available bool   `json:"available"`
	Detail    string `json:"detail,omitempty"`
}

// Modules reports every known module: whether the instance enabled it and
// whether it can run in this version.
func (s *Server) Modules() []ModuleJSON {
	out := []ModuleJSON{}
	for _, n := range modules.Known() {
		m := ModuleJSON{Name: string(n), Enabled: s.mods.Has(n)}
		switch {
		case !m.Enabled:
			m.Detail = modules.ErrDisabled.Error()
		case s.modState[n] != nil:
			m.Detail = s.modState[n].Error()
		default:
			m.Available = true
		}
		out = append(out, m)
	}
	return out
}

// RequireModule is the access control of a module: it returns nil only when
// the module is enabled and available. Otherwise the refusal is journaled
// before it is returned; if it cannot be journaled, that failure is returned
// too (fail closed either way).
func (s *Server) RequireModule(ctx context.Context, n modules.Name, mandateID, requestID, who string) error {
	return s.requireModule(ctx, n, "", mandateID, requestID, who)
}

func (s *Server) requireModule(ctx context.Context, n modules.Name, engine, mandateID, requestID, who string) error {
	var refusal error
	switch {
	case !s.mods.Has(n):
		refusal = modules.ErrDisabled
	case s.modState[n] != nil:
		refusal = s.modState[n]
	default:
		return nil
	}
	err := fmt.Errorf("module %s: %w", n, refusal)
	data := map[string]string{"module": string(n), "reason": refusal.Error()}
	if engine != "" {
		data["engine"] = engine
	}
	if jerr := s.journal(ctx, "module.refused", mandateID, requestID, who, data); jerr != nil {
		return errors.Join(err, fmt.Errorf("refusal not journaled: %w", jerr))
	}
	return err
}

// gate attributes the request's engine to a module and requires it. who is
// the caller (requester or approver), recorded in the journal. An engine no
// module owns is refused too, journaled, before the decision point sees it.
func (s *Server) gate(ctx context.Context, req model.ActionRequest, who string) error {
	owner, ok := s.registry.Owner(req.Engine)
	if !ok {
		err := fmt.Errorf("engine %q: %w", req.Engine, modules.ErrUnattributed)
		if jerr := s.journal(ctx, "module.refused", req.MandateID, req.ID, who,
			map[string]string{"engine": req.Engine, "reason": modules.ErrUnattributed.Error()}); jerr != nil {
			return errors.Join(err, fmt.Errorf("refusal not journaled: %w", jerr))
		}
		return err
	}
	return s.requireModule(ctx, owner, req.Engine, req.MandateID, req.ID, who)
}

// engineModule is a module that contributes engines to the instance.
type engineModule interface {
	modules.Module
	Register(*policy.MemStore)
	Factories() []app.EngineFactory
	Findings() map[string]func([]byte) (finding.Batch, error)
}

// checkAttribution verifies that every engine is owned by a module that is
// enabled and available.
func checkAttribution(engines []EngineJSON, reg modules.Registry, set modules.Set, state map[modules.Name]error) error {
	for _, e := range engines {
		owner, ok := reg.Owner(e.Name)
		if !ok {
			return fmt.Errorf("engine %q: %w", e.Name, modules.ErrUnattributed)
		}
		if !set.Has(owner) {
			return fmt.Errorf("engine %q of module %s: %w", e.Name, owner, modules.ErrDisabled)
		}
		if err := state[owner]; err != nil {
			return fmt.Errorf("engine %q of module %s: %w", e.Name, owner, err)
		}
	}
	return nil
}

// engineOf describes an engine for the console. catalog gives each
// technique's default ports (nil: none known).
func engineOf(d orchestrator.Description, catalog policy.TechniqueCatalog) EngineJSON {
	e := EngineJSON{Name: d.Name, Version: d.Version, Techniques: []TechniqueJSON{}}
	for _, t := range d.Techniques {
		tj := TechniqueJSON{Name: t.Name, MinLevel: t.MinLevel.String(), Impact: t.Impact}
		for _, p := range t.Params {
			tj.Params = append(tj.Params, ParamJSON{Name: p.Name, Required: p.Required, Group: p.Group, Example: p.Example})
		}
		if catalog != nil {
			if info, err := catalog.Technique(context.Background(), d.Name, t.Name); err == nil {
				tj.DefaultPorts = append([]int(nil), info.DefaultPorts...)
			}
		}
		e.Techniques = append(e.Techniques, tj)
	}
	return e
}

// App exposes the assembly (tests, read-only use).
func (s *Server) App() *app.App { return s.app }

// SocketPath is where Serve listens.
func (s *Server) SocketPath() string {
	if s.cfg.Socket != "" {
		return s.cfg.Socket
	}
	return filepath.Join(s.cfg.DataDir, SocketFile)
}

// Close signs a final checkpoint and releases the ledger.
func (s *Server) Close(ctx context.Context) error {
	s.closeSweeps() // their batches journal into the ledger closed below
	if s.notifier != nil {
		s.notifier.Close()
	}
	var serr, herr, aerr error
	if s.health != nil {
		aerr = s.RecordHealth()
	}
	if s.store != nil {
		serr = s.store.Close()
	}
	if s.hunts != nil {
		herr = s.hunts.Close()
	}
	var cerr, ierr error
	if s.cases != nil {
		cerr = s.cases.Close()
	}
	if s.improve != nil {
		ierr = s.improve.Close()
	}
	return errors.Join(s.app.Close(ctx), serr, herr, cerr, ierr, aerr)
}

func (s *Server) journal(ctx context.Context, kind, mandateID, requestID, who string, data map[string]string) error {
	_, err := s.app.Ledger.Append(ctx, audit.Event{
		Time: s.clock.Now().UTC(), Actor: who, Kind: kind, MandateID: mandateID, RequestID: requestID, Data: data,
	})
	return err
}

func newID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return "req-" + hex.EncodeToString(b[:])
}

// Serve listens on the socket until ctx is cancelled, then waits for the
// operations in flight (their contexts are cancelled too, so engines stop).
func (s *Server) Serve(ctx context.Context) error {
	if s.socketGroupID != nil {
		if err := checkSocketParent(filepath.Dir(s.SocketPath())); err != nil {
			return fmt.Errorf("ctl: socket directory %s: %w", filepath.Dir(s.SocketPath()), err)
		}
	}
	ln, err := listenUnix(s.SocketPath())
	if err != nil {
		return err
	}
	if s.socketGroupID != nil {
		if err := setSocketGroup(s.SocketPath(), *s.socketGroupID); err != nil {
			_ = ln.Close()
			_ = os.Remove(s.SocketPath())
			return fmt.Errorf("ctl: socket group: %w", err)
		}
	}
	defer func() { _ = os.Remove(s.SocketPath()) }()
	return s.ServeListener(ctx, ln)
}

// ServeListener is Serve on an existing listener.
func (s *Server) ServeListener(ctx context.Context, ln net.Listener) error {
	ctx, cancel := context.WithCancel(ctx)
	defer func() {
		cancel() // stops the connectors, then waits for them
		s.connWG.Wait()
	}()
	if err := s.StartConnectors(ctx); err != nil {
		_ = ln.Close()
		return err
	}
	// Stops kept in the emergency journal reach the ledger as soon as it
	// accepts them (§5.2 of the November 2026 report).
	s.connWG.Add(1)
	go s.runEmergencyReconcile(ctx)
	if s.oncall != nil {
		s.connWG.Add(1)
		go func() { defer s.connWG.Done(); s.oncall.Run(ctx) }()
	}
	if s.blue != nil {
		// A source that falls silent is an alert, not only a dashboard
		// line (§10.1, scenario 4).
		s.connWG.Add(1)
		go s.runSilenceWatch(ctx)
	}
	if s.capTracker != nil && len(s.capProbes) > 0 {
		// Capability probes on their period (weekly by default, B40).
		s.connWG.Add(1)
		go s.runCapacity(ctx)
	}
	if s.store != nil {
		// Retention and sealing also run when no event arrives (D1).
		s.connWG.Add(1)
		go s.runStoreMaintenance(ctx)
	}
	go func() { <-ctx.Done(); _ = ln.Close() }()
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { _ = c.Close() }()
			s.handle(ctx, c)
		}()
	}
}

// listenUnix refuses to take over a live server and replaces a stale socket.
func listenUnix(path string) (net.Listener, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	if c, err := net.DialTimeout("unix", path, time.Second); err == nil {
		_ = c.Close()
		return nil, errors.New("ctl: a server is already listening on " + path)
	}
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return nil, errors.New("ctl: " + path + " exists and is not a socket")
		}
		_ = os.Remove(path)
	}
	// Narrow the umask for the bind, so the socket is never reachable by
	// others, not even for an instant.
	ln, err := listenRestricted(path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		_ = ln.Close()
		return nil, err
	}
	return ln, nil
}

func (s *Server) handle(ctx context.Context, c net.Conn) {
	_ = c.SetDeadline(time.Now().Add(connIdle))
	line, err := bufio.NewReader(io.LimitReader(c, maxRequestBytes+1)).ReadBytes('\n')
	if err != nil && !(errors.Is(err, io.EOF) && len(line) > 0) {
		return
	}
	var resp Response
	if len(line) > maxRequestBytes {
		resp = Response{Error: "request too large"}
	} else {
		var env Envelope
		if err := json.Unmarshal(line, &env); err != nil {
			resp = Response{Error: "malformed request"}
		} else {
			// The operation itself may run long (an engine); only the read
			// above is bounded by the idle deadline.
			_ = c.SetDeadline(time.Time{})
			subject, authErr := s.authenticatedSubject(c, env.As)
			if authErr != nil {
				resp = Response{Error: authErr.Error()}
			} else {
				env.As = subject
				resp = s.dispatch(ctx, env)
			}
		}
	}
	b, err := json.Marshal(resp)
	if err != nil {
		b = []byte(`{"ok":false,"error":"internal: response not encodable"}`)
	}
	_ = c.SetWriteDeadline(time.Now().Add(connIdle))
	_, _ = c.Write(append(b, '\n'))
}

// authenticatedSubject returns the subject of the request. With
// world.json local_users, it is the subject bound to the caller's Linux
// account, read from the kernel (SO_PEERCRED) and never from the request: a
// declared -as must match it. Without local_users, the declared subject is
// taken as is (development, single-operator instance).
func (s *Server) authenticatedSubject(c net.Conn, declared string) (string, error) {
	if len(s.localSubjects) == 0 {
		return declared, nil
	}
	uid, err := peerUID(c)
	if err != nil {
		return "", fmt.Errorf("authenticate local peer: %w", err)
	}
	return s.subjectFor(uid, declared)
}

// subjectFor decides the subject of a request from the caller's kernel UID
// and the declared identity: a local user is always itself; a declared
// console delegate may name one of its listed subjects, and only those.
func (s *Server) subjectFor(uid uint32, declared string) (string, error) {
	if set, ok := s.delegates[uid]; ok {
		if declared == "" {
			// A service call of the console itself (lists, owned assets):
			// no subject, so any operation that needs one refuses it.
			return "", nil
		}
		normalized, valid := policy.NormalizeSubject(declared)
		if !valid {
			return "", errors.New("the console must name the person it acts for")
		}
		if !set[normalized] {
			return "", errors.New("this console is not allowed to act for this identity (world.json console_delegates)")
		}
		return normalized, nil
	}
	subject, ok := s.localSubjects[uid]
	if !ok {
		return "", errors.New("local account is not registered for this GHOST instance")
	}
	if declared != "" {
		normalized, valid := policy.NormalizeSubject(declared)
		if !valid || normalized != subject {
			return "", errors.New("declared identity does not match the authenticated local account")
		}
	}
	return subject, nil
}

// checkSocketParent ensures the members of the socket group can traverse
// the socket directory but cannot replace or unlink the socket.
func checkSocketParent(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return errors.New("must be a real directory")
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return errors.New("must not be writable by group or others")
	}
	if fi.Mode().Perm()&0o011 == 0 {
		return errors.New("must allow group or other directory traversal")
	}
	return nil
}

func (s *Server) dispatch(ctx context.Context, env Envelope) Response {
	if env.As != "" {
		n, ok := policy.NormalizeSubject(env.As)
		if !ok {
			return Response{Error: "invalid identity: printable ASCII without spaces, at most 256 characters"}
		}
		env.As = n
	}
	switch env.Op {
	case OpKill, OpPing, OpBlueHalt:
		// A stop never waits, not even behind a pending verify (itself
		// waiting for an engine run): it is what cuts that run.
	case OpVerify, OpBlueReport, OpBlueExerciseEvaluate:
		// These read the whole ledger: nothing is appended meanwhile.
		s.op.Lock()
		defer s.op.Unlock()
	default:
		s.op.RLock()
		defer s.op.RUnlock()
	}
	data, err := s.run(ctx, env)
	resp := Response{OK: err == nil}
	if err != nil {
		resp.Error = err.Error()
	}
	if data != nil {
		b, merr := json.Marshal(data)
		if merr != nil {
			return Response{Error: "internal: result not encodable"}
		}
		resp.Data = b
	}
	return resp
}

func decode(raw json.RawMessage, v any) error {
	if len(raw) == 0 {
		return errors.New("missing data")
	}
	return strictDecode(raw, v)
}

func (s *Server) run(ctx context.Context, env Envelope) (any, error) {
	switch env.Op {
	case OpPing:
		return map[string]string{"status": "ok"}, nil
	case OpEngines:
		return s.engines, nil
	case OpModules:
		return s.Modules(), nil
	case OpMandateList:
		return s.listMandates(ctx)
	case OpMandatePublish:
		var m model.Mandate
		if err := decode(env.Data, &m); err != nil {
			return nil, err
		}
		return s.publish(ctx, m, env.As)
	case OpSubmit:
		var r RequestJSON
		if err := decode(env.Data, &r); err != nil {
			return nil, err
		}
		if err := r.Check(); err != nil {
			return nil, err
		}
		if env.As != "" {
			r.As = env.As
		}
		return s.submit(ctx, r)
	case OpSweepStart:
		var r SweepRequest
		if err := decode(env.Data, &r); err != nil {
			return nil, err
		}
		if env.As != "" {
			r.Request.As = env.As
		}
		return s.sweepStart(ctx, r)
	case OpSweepStatus:
		var r SweepID
		if len(env.Data) > 0 {
			if err := decode(env.Data, &r); err != nil {
				return nil, err
			}
		}
		return s.sweepStatus(r)
	case OpSweepStop:
		var r SweepID
		if err := decode(env.Data, &r); err != nil {
			return nil, err
		}
		return s.sweepStop(ctx, env.As, r)
	case OpApprovalShow, OpApprovalStatus, OpApprove, OpRefuse, OpRevoke:
		var r ApprovalRequest
		if err := decode(env.Data, &r); err != nil {
			return nil, err
		}
		if err := r.Request.Check(); err != nil {
			return nil, err
		}
		return s.approvalOp(ctx, env.Op, env.As, r)
	case OpKill:
		var k KillRequest
		if err := decode(env.Data, &k); err != nil {
			return nil, err
		}
		return s.kill(ctx, k, env.As)
	case OpKillLift:
		var k KillRequest
		if err := decode(env.Data, &k); err != nil {
			return nil, err
		}
		return s.killLift(ctx, k, env.As)
	case OpCheckpoint:
		cp, err := s.app.Checkpoint(ctx)
		if errors.Is(err, audit.ErrNothingToCheckpoint) {
			return nil, errors.New("nothing new to checkpoint")
		}
		if err != nil {
			return nil, err
		}
		return cp, nil
	case OpVerify:
		return s.verify(ctx)
	case OpBlueIngest:
		var r BlueIngestRequest
		if err := decode(env.Data, &r); err != nil {
			return nil, err
		}
		return s.blueIngest(ctx, env.As, r)
	case OpBlueStatus:
		return s.blueStatus(ctx, env.As)
	case OpBlueSourcesHealth:
		return s.sourcesHealth(ctx, env.As)
	case OpBlueResponses:
		var r BlueResponsesRequest
		if len(env.Data) > 0 {
			if err := decode(env.Data, &r); err != nil {
				return nil, err
			}
		}
		return s.blueResponses(ctx, env.As, r)
	case OpBlueRespond:
		var r BlueResponseID
		if err := decode(env.Data, &r); err != nil {
			return nil, err
		}
		return s.blueRespond(ctx, env.As, r)
	case OpBlueHalt:
		var r BlueHaltRequest
		if len(env.Data) > 0 {
			if err := decode(env.Data, &r); err != nil {
				return nil, err
			}
		}
		return s.blueHalt(ctx, env.As, r)
	case OpBlueResume:
		return s.blueResume(ctx, env.As)
	case OpBlueHuntSave, OpBlueHuntRetire, OpBlueHuntList, OpBlueHuntRun, OpBlueHuntTemplates:
		return s.blueHunt(ctx, env.Op, env.As, func(v any) error {
			if len(env.Data) == 0 && (env.Op == OpBlueHuntList || env.Op == OpBlueHuntTemplates) {
				return nil // no filter
			}
			return decode(env.Data, v)
		})
	case OpBlueCaseOpen, OpBlueCaseList, OpBlueCaseShow, OpBlueCaseLink, OpBlueCaseNote, OpBlueCaseStatus,
		OpBlueCaseAssign, OpBlueCasePriority, OpBlueCaseTask, OpBlueCaseHypothesis, OpBlueCaseMerge, OpBlueCaseSplit, OpBlueCaseSLA, OpBlueCaseTicket, OpBlueCaseTicketSync,
		OpBlueCaseCollect, OpBlueCaseVerify, OpBlueCaseTimeline, OpBlueCaseExport,
		OpBlueCasePlaybooks, OpBlueCasePlaybook, OpBlueCaseStep, OpBlueCaseEvidence, OpBlueCaseIncident:
		var r BlueCaseRequest
		if len(env.Data) > 0 {
			if err := decode(env.Data, &r); err != nil {
				return nil, err
			}
		}
		return s.blueCase(ctx, env.Op, env.As, r)
	case OpBlueFeedback, OpBlueTuning, OpBlueExerciseSave, OpBlueExerciseList, OpBlueExerciseEvaluate,
		OpBlueScenarioSave, OpBlueScenarioList, OpBlueRegress, OpBlueReport:
		var r BlueImproveRequest
		if len(env.Data) > 0 {
			if err := decode(env.Data, &r); err != nil {
				return nil, err
			}
		}
		return s.blueImprove(ctx, env.Op, env.As, r)
	case OpBlueHealth:
		return s.blueHealth(ctx)
	case OpBlueSeries:
		var q metrics.Query
		if err := decode(env.Data, &q); err != nil {
			return nil, err
		}
		return s.blueSeries(ctx, env.As, q)
	case OpBlueSeriesList:
		var r BlueSeriesListRequest
		if err := decode(env.Data, &r); err != nil {
			return nil, err
		}
		return s.blueSeriesList(ctx, env.As, r)
	case OpBlueOnCall, OpBlueAck, OpBlueOnCallSet:
		return s.blueOnCall(ctx, env.Op, env.As, func(v any) error { return decode(env.Data, v) })
	case OpAssetsOwned:
		return s.assetsOwned(ctx)
	case OpBlueQueue, OpBlueQueueClaim, OpBlueQueueEscalate, OpBlueQueueTime, OpBlueQueueReport, OpBlueAccessGrant, OpBlueAccessRevoke, OpBlueAccessList:
		var r BlueQueueRequest
		if err := decode(env.Data, &r); err != nil {
			return nil, err
		}
		return s.blueQueue(ctx, env.Op, env.As, r)
	case OpBlueCoverage:
		return s.blueCoverage(ctx, env.As)
	case OpBlueIntelReload:
		return s.blueIntelReload(ctx, env.As)
	case OpBlueRelease:
		var r BlueResponseID
		if err := decode(env.Data, &r); err != nil {
			return nil, err
		}
		return s.blueRelease(ctx, env.As, r)
	case OpBluePreview:
		var r BlueResponseID
		if err := decode(env.Data, &r); err != nil {
			return nil, err
		}
		return s.bluePreview(ctx, env.As, r)
	case OpBlueQuery:
		var q BlueQueryRequest
		if err := decode(env.Data, &q); err != nil {
			return nil, err
		}
		return s.blueQuery(ctx, env.As, q)
	case OpBlueInvestigate:
		var r BlueInvestigateRequest
		if err := decode(env.Data, &r); err != nil {
			return nil, err
		}
		return s.blueInvestigate(ctx, env.As, r)
	case OpBlueAnalyze:
		var r BlueInvestigateRequest
		if err := decode(env.Data, &r); err != nil {
			return nil, err
		}
		return s.blueAnalyze(ctx, env.As, r)
	case OpBlueQuarantine:
		var r BlueQuarantineRequest
		if err := decode(env.Data, &r); err != nil {
			return nil, err
		}
		return s.blueQuarantine(ctx, env.As, r)
	case OpBlueDashboard:
		var r BlueDashboardRequest
		if len(env.Data) > 0 {
			if err := decode(env.Data, &r); err != nil {
				return nil, err
			}
		}
		return s.blueDashboard(ctx, env.As, r)
	case OpBlueOrgExport:
		var r BlueOrgExportRequest
		if err := decode(env.Data, &r); err != nil {
			return nil, err
		}
		return s.blueOrgExport(ctx, env.As, r)
	case OpBlueIncidents:
		return s.blueIncidents(ctx, env.As)
	case OpBlueAsk:
		var r BlueAskRequest
		if err := decode(env.Data, &r); err != nil {
			return nil, err
		}
		return s.blueAsk(ctx, env.As, r)
	case OpBlueAlerts:
		var r BlueAlertsRequest
		if len(env.Data) > 0 {
			if err := decode(env.Data, &r); err != nil {
				return nil, err
			}
		}
		return s.blueAlerts(ctx, env.As, r)
	default:
		return nil, fmt.Errorf("unknown operation %q", env.Op)
	}
}

// submit takes the request through app.Submit, the one authorized path.
func (s *Server) submit(ctx context.Context, in RequestJSON) (any, error) {
	req := in.Action(s.clock.Now(), newID)
	// Derived parameters (the rollback plan text of remediate) are written
	// by the engine before anything reads the request: the request returned,
	// approved and executed is the completed one (C12).
	if s.app.Orchestrator != nil {
		req = s.app.Orchestrator.Complete(req)
	}
	out := SubmitResult{Request: RequestOf(req)}
	if err := s.gate(ctx, req, req.RequestedBy); err != nil {
		out.Status = "error"
		return out, err
	}
	started := s.clock.Now().UTC()
	res, err := s.app.Submit(ctx, req)
	if res.Decision.RequestID != "" {
		out.Decision = decisionOf(res.Decision)
	}
	// Deconfliction (C4): an executed request is an assessment; so is an
	// allowed one that then failed or was interrupted, since it may have
	// sent traffic before it stopped (recorded as not completed).
	switch {
	case err == nil && res.Status == orchestrator.StatusExecuted:
		s.recordAssessment(ctx, req, started, true)
	case err != nil && res.Decision.Outcome == model.Allow:
		s.recordAssessment(ctx, req, started, false)
	}
	if err != nil {
		// The refusal or failure is journaled by the core; the decision, when
		// there is one, is shown with the error.
		out.Status = "error"
		return out, err
	}
	out.Status = string(res.Status)
	switch res.Status {
	case orchestrator.StatusExecuted:
		out.Result = resultOf(res.Result.Summary, res.Result.Evidence, evidenceDigest(res.Result.Evidence))
		out.Result.Findings, out.Result.FindingsError = findingsOf(s.adapters, req, res.Result.Evidence)
	case orchestrator.StatusAwaitingApproval:
		ap, aerr := s.approvalView(ctx, req)
		if aerr == nil {
			ap.NextStep = fmt.Sprintf("approvers (other than %q) run: ghostd approval approve -in REQUEST.json -as NAME; then submit the same request again", req.RequestedBy)
			out.Approval = &ap
		}
	}
	return out, nil
}

func (s *Server) approvalView(ctx context.Context, req model.ActionRequest) (ApprovalJSON, error) {
	p, err := s.app.Approvals.Present(ctx, req)
	if err != nil {
		return ApprovalJSON{}, err
	}
	st, err := s.app.Approvals.Status(ctx, req)
	if err != nil {
		return ApprovalJSON{}, err
	}
	return ApprovalJSON{
		Digest: hex.EncodeToString(p.Digest[:]), Risk: p.Risk, Impact: p.Impact, Rollback: p.Rollback,
		Targets: p.Targets, Technique: p.Technique, RequestedBy: p.RequestedBy,
		RequiredTotal: p.RequiredTotal, RequiredClient: p.RequiredClient,
		Granted: st.Granted, GrantedClient: st.GrantedClient, ApprovedBy: append([]string{}, st.ApprovedBy...),
		Refused: st.Refused, Halted: st.Halted, Satisfied: st.Satisfied,
	}, nil
}

func (s *Server) approvalOp(ctx context.Context, op, who string, r ApprovalRequest) (any, error) {
	if r.Request.ID == "" || r.Request.CreatedAt == nil {
		return nil, errors.New("the request must carry its id and created_at, exactly as echoed by submit (the approval is bound to its digest)")
	}
	req := r.Request.Action(s.clock.Now(), newID)
	// The caller (approver) is journaled, not the requester.
	if err := s.gate(ctx, req, who); err != nil {
		return nil, err
	}
	switch op {
	case OpApprove:
		sig := model.Signature{}
		if r.KeyID != "" || r.Signature != "" {
			b, decodeErr := base64.StdEncoding.DecodeString(r.Signature)
			if decodeErr != nil {
				return nil, errors.New("approval signature must be standard base64")
			}
			sig = model.Signature{Signer: who, KeyID: r.KeyID, SignedAt: s.clock.Now(), Signature: b}
		}
		if _, err := s.app.Approvals.Approve(ctx, req, who, sig); err != nil {
			return nil, err
		}
	case OpRefuse:
		if err := s.app.Approvals.Refuse(ctx, req, who, r.Reason); err != nil {
			return nil, err
		}
	case OpRevoke:
		if err := s.app.Approvals.Revoke(ctx, req, who); err != nil {
			return nil, err
		}
	}
	return s.approvalView(ctx, req)
}

// verify signs the pending entries, then verifies the whole ledger with the
// public key written next to it (the check ghost-verify does).
func (s *Server) verify(ctx context.Context) (any, error) {
	if _, err := s.app.Checkpoint(ctx); err != nil && !errors.Is(err, audit.ErrNothingToCheckpoint) {
		return nil, err
	}
	return VerifyDir(s.app.Dir, s.app.PubPath)
}

// VerifyDir verifies a ledger directory against a public key file, as
// ghost-verify does (without anchors).
func VerifyDir(ledgerDir, pubPath string) (VerifyResult, error) {
	res := VerifyResult{
		Ledger: ledgerDir, PublicKey: pubPath,
		Command: "ghost-verify -key " + pubPath + " " + ledgerDir,
	}
	pemData, err := readBounded(pubPath)
	if err != nil {
		return res, err
	}
	pubs, err := audit.ParseLedgerKeysPEM(pemData)
	if err != nil {
		return res, err
	}
	rep, err := audit.Verify(ledgerDir, pubs)
	if err != nil {
		res.Error = err.Error()
		return res, nil
	}
	res.Valid, res.Entries, res.Checkpoints = true, rep.Entries, rep.Checkpoints
	return res, nil
}

func evidenceDigest(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
