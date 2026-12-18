// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package dbaudit is GHOST's read-only database service inventory engine
// (catalog entry "database-exposure-inventory",
// docs/ghost/INVENTAIRE-PROTOCOLES.md). Per address and declared port it makes
// one connection and performs only the opening step of the service's own
// protocol, before any credential could be presented:
//
//   - MySQL / MariaDB: reads the greeting the server sends first (version and
//     whether it offers TLS); the engine sends nothing;
//   - PostgreSQL: sends the 8-byte SSLRequest every client starts with and
//     reads the one-byte answer (TLS offered or not);
//   - Redis: sends the inert PING command and reads the one-line answer, which
//     tells whether the service executes commands without authentication.
//
// It never logs in, runs no query, reads no data and writes nothing. Which
// protocol a port speaks comes from the usual port (3306, 5432, 6379) or from
// the operator's "probes" parameter ("5433=postgres,6380=redis"); a port with
// no declared protocol is refused rather than guessed.
//
// Findings: a database service that offers no TLS, and a Redis service that
// executes commands without authentication.
package dbaudit

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/netinv"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/orchestrator"
	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
)

const (
	Name         = "dbaudit"
	Version      = "0.1.0"
	Technique    = "database-inventory"
	ReportFormat = "ghost.dbaudit.v1"

	// ParamProbes declares the protocol of non-standard ports:
	// "port=kind,..." with kind one of mysql, postgres, redis.
	ParamProbes = "probes"

	KindMySQL    = "mysql"
	KindPostgres = "postgres"
	KindRedis    = "redis"
	KindMSSQL    = "mssql"
	KindElastic  = "elasticsearch"
	KindMongo    = "mongodb"

	maxProbes = 32
)

// Config is the engine's configuration (bounds and egress).
type Config = netinv.Config

var defaultKinds = map[int]string{3306: KindMySQL, 5432: KindPostgres, 6379: KindRedis, 1433: KindMSSQL, 9200: KindElastic, 27017: KindMongo}

func spec() netinv.Spec {
	return netinv.Spec{
		Name: Name, Version: Version, Technique: Technique, ReportFormat: ReportFormat,
		DefaultPorts: []int{1433, 3306, 5432, 6379, 9200, 27017}, Level: model.L2, Network: "tcp", FragileSafe: false, RunIDPrefix: "dbi",
		CheckParams: func(p map[string]string) error { _, err := parseProbes(p[ParamProbes]); return err },
		Impact: "one short connection per address and port, limited to the opening step of the database protocol " +
			"(MySQL greeting read, PostgreSQL SSLRequest, Redis PING, SQL Server PRELOGIN, Elasticsearch GET /, MongoDB hello); no login, no query, nothing written; " +
			"paced by the token's rate; not for fragile assets",
	}
}

// New builds the engine.
func New(cfg Config) *netinv.Engine { return netinv.New(spec(), cfg, probe) }

// Catalog is the engine's technique for the decision point.
func Catalog() map[string]policy.TechniqueInfo { return New(Config{}).Catalog() }

// Factory binds the engine to the assembly's egress controller.
func Factory(cfg Config) func(*netinv.Controller) orchestrator.Engine {
	return func(c *netinv.Controller) orchestrator.Engine {
		if c != nil {
			cfg.Egress = c
		}
		return New(cfg)
	}
}

// Register records the engine's technique in a technique store.
func Register(s interface {
	PutTechnique(engine, technique string, info policy.TechniqueInfo)
}) {
	New(Config{}).Register(s)
}

// parseProbes validates a ParamProbes value.
func parseProbes(raw string) (map[int]string, error) {
	out := map[int]string{}
	if strings.TrimSpace(raw) == "" {
		return out, nil
	}
	for _, f := range strings.Split(raw, ",") {
		ps, kind, ok := strings.Cut(strings.TrimSpace(f), "=")
		port, err := strconv.Atoi(ps)
		if !ok || err != nil || port < 1 || port > 65535 {
			return nil, fmt.Errorf("dbaudit: invalid %s entry %q (want port=kind)", ParamProbes, netinv.OneLine(f))
		}
		switch kind {
		case KindMySQL, KindPostgres, KindRedis, KindMSSQL, KindElastic, KindMongo:
		default:
			return nil, fmt.Errorf("dbaudit: unknown protocol %q for port %d (mysql, postgres, redis, mssql, elasticsearch or mongodb)", netinv.OneLine(kind), port)
		}
		out[port] = kind
		if len(out) > maxProbes {
			return nil, fmt.Errorf("dbaudit: more than %d %s entries", maxProbes, ParamProbes)
		}
	}
	return out, nil
}

// kindFor returns the protocol declared for port.
func kindFor(params map[string]string, port int) (string, error) {
	declared, err := parseProbes(params[ParamProbes])
	if err != nil {
		return "", err
	}
	if k, ok := declared[port]; ok {
		return k, nil
	}
	if k, ok := defaultKinds[port]; ok {
		return k, nil
	}
	return "", fmt.Errorf("dbaudit: no protocol declared for port %d; add %s=%d=<mysql|postgres|redis|mssql|elasticsearch|mongodb>", port, ParamProbes, port)
}

// Service is what the opening step found on one port.
type Service struct {
	Port     int    `json:"port"`
	Protocol string `json:"protocol"` // "tcp"
	Kind     string `json:"kind"`     // mysql, postgres or redis (as declared)

	// Identified is true once the service answered as that protocol does.
	Identified bool `json:"identified"`
	// Version is what a MySQL/MariaDB greeting announces (a claim, bounded).
	Version string `json:"version,omitempty"`
	// TLSKnown is true when the opening step says whether TLS is offered;
	// TLSOffered is then meaningful.
	TLSKnown   bool `json:"tls_known"`
	TLSOffered bool `json:"tls_offered"`
	// AuthKnown is true when the opening step says whether commands run
	// without authentication (Redis); NoAuthentication is then meaningful.
	AuthKnown        bool `json:"auth_known"`
	NoAuthentication bool `json:"no_authentication"`

	Note string `json:"note,omitempty"`
}
