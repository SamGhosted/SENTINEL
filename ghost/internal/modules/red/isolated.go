package red

import (
	"encoding/json"

	"github.com/SamGhosted/SENTINEL/ghost/internal/egress"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/cbom"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/discovery"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/passive"
	"github.com/SamGhosted/SENTINEL/ghost/internal/isolation"
	"github.com/SamGhosted/SENTINEL/ghost/internal/orchestrator"
)

// ChildRegistry lists the red engines an isolated engine process can run
// (docs/ghost/ISOLATION.md). Pass it to isolation.MaybeRunChild at the start
// of every program that assembles the red module with Isolation set. Each
// engine is built with the same default configuration as Factories builds it
// in the host; the only way out of the process is the dialer the registry
// hands to the engine.
func ChildRegistry() isolation.Registry {
	return isolation.Registry{
		passive.Name: func(json.RawMessage, egress.Opener) (orchestrator.Engine, error) {
			return passive.New(), nil
		},
		cbom.Name: func(_ json.RawMessage, o egress.Opener) (orchestrator.Engine, error) {
			return cbom.New(cbom.Config{Egress: o}), nil
		},
		discovery.Name: func(_ json.RawMessage, o egress.Opener) (orchestrator.Engine, error) {
			return discovery.New(discovery.Config{Egress: o}), nil
		},
	}
}
