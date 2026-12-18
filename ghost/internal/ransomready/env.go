// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package ransomready

import (
	"fmt"
	"strings"
)

// Environment of the backup drivers (credentials are secrets: in .env or
// the service's environment, later in the vault, E2).
const (
	EnvPBSURL      = "GHOST_BACKUP_PBS_URL"
	EnvPBSToken    = "GHOST_BACKUP_PBS_TOKEN" // #nosec G101 -- the name of a variable (user@realm!tokenid:secret)
	EnvPBSIsolated = "GHOST_BACKUP_PBS_ISOLATED"
	EnvVeeamURL    = "GHOST_BACKUP_VEEAM_URL"
	EnvVeeamUser   = "GHOST_BACKUP_VEEAM_USER"
	EnvVeeamPass   = "GHOST_BACKUP_VEEAM_PASSWORD" // #nosec G101 -- the name of a variable
	EnvVeeamIso    = "GHOST_BACKUP_VEEAM_ISOLATED"
	EnvSynoURL     = "GHOST_BACKUP_SYNOLOGY_URL"
	EnvSynoUser    = "GHOST_BACKUP_SYNOLOGY_USER"
	EnvSynoPass    = "GHOST_BACKUP_SYNOLOGY_PASSWORD" // #nosec G101 -- the name of a variable
	EnvSynoIso     = "GHOST_BACKUP_SYNOLOGY_ISOLATED"
	EnvResticFiles = "GHOST_BACKUP_RESTIC" // repo=…,path=…[,isolated=1] separated by ";"
	EnvBorgFiles   = "GHOST_BACKUP_BORG"
	EnvS3Files     = "GHOST_BACKUP_S3" // paths separated by ";"
)

func list(v string) []string {
	var out []string
	for _, x := range strings.Split(v, ",") {
		if x = strings.TrimSpace(x); x != "" {
			out = append(out, x)
		}
	}
	return out
}

// DriversFromEnv builds the configured drivers. A half configuration is
// refused; the error never holds a secret.
func DriversFromEnv(getenv func(string) string) ([]Driver, error) {
	var ds []Driver
	if u, tok := getenv(EnvPBSURL), getenv(EnvPBSToken); u != "" || tok != "" {
		if u == "" || tok == "" || httpsURL(u) != nil {
			return nil, fmt.Errorf("%w: pbs needs %s (https) and %s", ErrDriver, EnvPBSURL, EnvPBSToken)
		}
		ds = append(ds, PBS{Base: u, Token: tok, Isolated: list(getenv(EnvPBSIsolated))})
	}
	for _, c := range []struct {
		url, user, pass, iso, name string
		mk                         func(u, user, pass string, iso []string) Driver
	}{
		{EnvVeeamURL, EnvVeeamUser, EnvVeeamPass, EnvVeeamIso, "veeam", func(u, us, p string, i []string) Driver { return Veeam{Base: u, User: us, Password: p, Isolated: i} }},
		{EnvSynoURL, EnvSynoUser, EnvSynoPass, EnvSynoIso, "synology", func(u, us, p string, i []string) Driver { return Synology{Base: u, User: us, Password: p, Isolated: i} }},
	} {
		u, us, p := getenv(c.url), getenv(c.user), getenv(c.pass)
		if u == "" && us == "" && p == "" {
			continue
		}
		if u == "" || us == "" || p == "" || httpsURL(u) != nil {
			return nil, fmt.Errorf("%w: %s needs %s (https), %s and %s", ErrDriver, c.name, c.url, c.user, c.pass)
		}
		ds = append(ds, c.mk(u, us, p, list(getenv(c.iso))))
	}
	for _, c := range []struct {
		env string
		mk  func(repo, path string, iso bool) Driver
	}{
		{EnvResticFiles, func(r, p string, i bool) Driver { return Restic{Repo: r, Path: p, Isolated: i} }},
		{EnvBorgFiles, func(r, p string, i bool) Driver { return Borg{Repo: r, Path: p, Isolated: i} }},
	} {
		for _, item := range strings.Split(getenv(c.env), ";") {
			if strings.TrimSpace(item) == "" {
				continue
			}
			kv := map[string]string{}
			for _, f := range strings.Split(item, ",") {
				k, v, _ := strings.Cut(strings.TrimSpace(f), "=")
				kv[k] = v
			}
			if kv["repo"] == "" || kv["path"] == "" {
				return nil, fmt.Errorf("%w: %s: each entry needs repo=… and path=…", ErrDriver, c.env)
			}
			ds = append(ds, c.mk(kv["repo"], kv["path"], kv["isolated"] == "1"))
		}
	}
	for _, p := range strings.Split(getenv(EnvS3Files), ";") {
		if p = strings.TrimSpace(p); p != "" {
			ds = append(ds, S3{Path: p})
		}
	}
	return ds, nil
}
