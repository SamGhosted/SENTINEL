package app

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
)

const (
	// LedgerSubdir is the ledger directory inside Config.DataDir.
	LedgerSubdir = "ledger"
	// PublicKeyFile is the verification key written next to the ledger, for
	// ghost-verify -key.
	PublicKeyFile = "ledger-pub.pem"
)

// Config says where the development state lives.
type Config struct {
	// DataDir holds the ledger and the public verification key (required).
	DataDir string
	// KeyPath is the ledger signing key file; created on first use. Empty
	// means an ephemeral in-memory key.
	KeyPath string
	// Stores are the decision data. Nil selects NewDemoStore.
	Stores *policy.MemStore
	// Resolver and Clock default to the demo resolver and the system clock.
	Resolver policy.Resolver
	Clock    policy.Clock
}

// App is the assembled decision point and its ledger.
type App struct {
	Engine  *policy.Engine
	Ledger  *audit.FileLedger
	Stores  *policy.MemStore
	PubPath string // public key PEM for ghost-verify
	Dir     string // ledger directory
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
	pemPub, err := audit.MarshalPublicKeyPEM(signer.Public())
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return nil, err
	}
	pubPath := filepath.Join(cfg.DataDir, PublicKeyFile)
	if err := os.WriteFile(pubPath, pemPub, 0o644); err != nil { // #nosec G306 -- public key
		return nil, err
	}
	dir := filepath.Join(cfg.DataDir, LedgerSubdir)
	ledger, err := audit.OpenFileLedger(dir, audit.Options{Signer: signer})
	if err != nil {
		return nil, err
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
		_ = ledger.Close()
		return nil, err
	}
	eng, err := policy.New(policy.Config{
		Mandates: stores, Assets: stores, Approvals: stores, Approvers: stores, Operators: stores,
		Techniques: stores, Deconfliction: stores, Candidates: stores, KillSwitch: stores, Issuances: stores,
		Resolver: resolver, Clock: clock, Ledger: ledger, SigningKey: tokenKey,
	})
	if err != nil {
		_ = ledger.Close()
		return nil, fmt.Errorf("app: build decision point: %w", err)
	}
	return &App{Engine: eng, Ledger: ledger, Stores: stores, PubPath: pubPath, Dir: dir}, nil
}

// Decide submits req to the decision point; the decision is journaled before
// it is returned.
func (a *App) Decide(ctx context.Context, req model.ActionRequest) (model.Decision, error) {
	return a.Engine.Decide(ctx, req)
}

// Close signs a final checkpoint over the pending entries, then releases the
// ledger.
func (a *App) Close(ctx context.Context) error {
	_, cpErr := a.Ledger.Checkpoint(ctx)
	if err := a.Ledger.Close(); err != nil {
		return err
	}
	return cpErr
}
