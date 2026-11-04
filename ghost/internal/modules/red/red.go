// Package red is the red module: the authorized assessment engines and their
// registration (decision D21). Enabled by default.
package red

import (
	"github.com/SamGhosted/SENTINEL/ghost/internal/app"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/cbom"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/discovery"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/passive"
	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
	"github.com/SamGhosted/SENTINEL/ghost/internal/modules"
	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
)

// Module implements modules.Module.
type Module struct{}

func (Module) Name() modules.Name { return modules.Red }

// Engines are the engine names owned by the module.
func (Module) Engines() []string { return []string{passive.Name, cbom.Name, discovery.Name} }

func (Module) Activate() error { return nil }

// Register declares the techniques of every red engine to the decision point.
func (Module) Register(stores *policy.MemStore) {
	passive.Register(stores)
	cbom.Register(stores)
	discovery.Register(stores)
}

// Factories builds the red engines, in a fixed order.
func (Module) Factories() []app.EngineFactory {
	return []app.EngineFactory{passive.Factory, cbom.Factory(cbom.Config{}), discovery.Factory(discovery.Config{})}
}

// Findings maps each red engine to its conversion of evidence into findings
// (§13). The findings adapters belong to the module, like the engines.
func (Module) Findings() map[string]func([]byte) (finding.Batch, error) {
	return map[string]func([]byte) (finding.Batch, error){
		passive.Name:   passive.Findings,
		cbom.Name:      cbom.Findings,
		discovery.Name: discovery.Findings,
	}
}
