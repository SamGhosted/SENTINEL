// Package blue is the blue module, continuous defense (decision D18). It is
// activated independently of the red module (D21), behind the per-module
// access control of the instance.
//
// This version provides the monitoring base (palier C1): the collector and
// the correlator of internal/blue/monitor, bound to the shared foundations of
// the instance (mandates, assets, kill switches, audit ledger). The module
// owns no assessment engine and modifies no monitored system; detection (C2)
// and response (C3) come next.
package blue

import (
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
	"github.com/SamGhosted/SENTINEL/ghost/internal/modules"
)

// Module implements modules.Module.
type Module struct{}

func (Module) Name() modules.Name { return modules.Blue }

// Engines is empty: monitoring is not an engine and never goes through the
// assessment path (it sends nothing to a monitored system).
func (Module) Engines() []string { return nil }

// Activate reports that the module can run.
func (Module) Activate() error { return nil }

// Monitor is the running monitoring base of the module: every accepted event
// goes to the correlator, then to the extra sinks, in order.
type Monitor struct {
	Collector  *monitor.Collector
	Correlator *monitor.Correlator
}

// MonitorConfig assembles a Monitor. Collector.Sinks are appended after the
// correlator.
type MonitorConfig struct {
	Collector   monitor.Config
	Correlation monitor.CorrelatorConfig
}

// NewMonitor builds the monitoring base. Every authorization input of the
// collector is required (see monitor.NewCollector).
func (Module) NewMonitor(cfg MonitorConfig) (*Monitor, error) {
	corr, err := monitor.NewCorrelator(cfg.Correlation)
	if err != nil {
		return nil, err
	}
	cc := cfg.Collector
	cc.Sinks = append([]monitor.Sink{corr}, cc.Sinks...)
	col, err := monitor.NewCollector(cc)
	if err != nil {
		return nil, err
	}
	return &Monitor{Collector: col, Correlator: corr}, nil
}
