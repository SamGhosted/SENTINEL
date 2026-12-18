// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package console

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// Console actions (evolution E1, docs/ghost/ASSISTANT-CONSOLE.md): every
// command used during the lab becomes an action of the console. An action
// runs a FIXED program with arguments built by GHOST from validated
// parameters, never a command line typed by the user. It is journaled
// before it runs (fail closed); the programs keep their own controls: the
// daemon's decision point and ledger, the ownership statement of an
// assessment, the approvals of a level-3 check.

// Param is one parameter of an action.
type Param struct {
	Name    string `json:"name"`
	Label   string `json:"label"` // French
	Kind    string `json:"kind"`  // text, network, file (uploaded content), bool
	Pattern string `json:"-"`
	Help    string `json:"help,omitempty"`
	// Accept lists the file types offered by the browser ("*": any).
	Accept string `json:"accept,omitempty"`
	re     *regexp.Regexp
}

// Action is one console action.
type Action struct {
	ID      string `json:"id"`
	Title   string `json:"title"`
	Explain string `json:"explain"`
	Role    string `json:"role"`
	Network bool   `json:"network"` // needs Internet (bases)
	// Brief says, in plain French, what the action will do before it is
	// launched (see briefs.go).
	Brief  *Brief  `json:"brief,omitempty"`
	Params []Param `json:"params"`
	// build returns the program and its arguments; internal actions set run.
	build func(a ActionEnv, p map[string]string) (string, []string, error)
	run   func(s *Server, r *http.Request, a ActionEnv, p map[string]string) (any, error)
	// after runs once the program has ended (job locked): it may reword
	// the output or pour the result into the console.
	after func(s *Server, env ActionEnv, j *Job)
}

// ActionEnv is what an action may use.
type ActionEnv struct {
	Data   string // ghostd's data directory
	Sock   string // ghostd's socket
	JobDir string // this run's directory (inputs written, outputs read)
	// Inventory is the console's central inventory file (Parc view).
	Inventory string
	User      string
	// Org is the console's organisation.
	Org string
	// Workspace is the console's own workspace (the updater installs the
	// bases there).
	Workspace string
}

// Runner runs a program (exec in production, a fake in tests).
type Runner interface {
	Run(ctx context.Context, prog string, args []string, dir string) (stdout, stderr []byte, code int, err error)
}

// ExecRunner runs the GHOST programs from a fixed directory.
type ExecRunner struct {
	Bin     string // directory of the GHOST programs, e.g. /usr/local/bin
	Timeout time.Duration
}

var allowedPrograms = map[string]bool{"ghostd": true, "ghost-trust": true, "ghost-updater": true, "ghost-apicu-hub": true, "ghost-pkgvuln": true}

func (e ExecRunner) Run(ctx context.Context, prog string, args []string, dir string) ([]byte, []byte, int, error) {
	if !allowedPrograms[prog] {
		return nil, nil, -1, fmt.Errorf("programme non autorisé : %s", prog)
	}
	path := filepath.Join(e.Bin, prog)
	if _, err := os.Stat(path); err != nil {
		return nil, nil, -1, fmt.Errorf("%s n'est pas installé (%s)", prog, path)
	}
	t := e.Timeout
	if t <= 0 {
		t = 30 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, t)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...) // #nosec G204 G702 -- fixed program, arguments built from validated parameters
	cmd.Dir = dir
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &limited{b: &out}, &limited{b: &errb}
	err := cmd.Run()
	code := 0
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		code, err = ee.ExitCode(), nil
	}
	return out.Bytes(), errb.Bytes(), code, err
}

type limited struct{ b *bytes.Buffer }

func (l *limited) Write(p []byte) (int, error) {
	if l.b.Len() < 4<<20 {
		l.b.Write(p[:min(len(p), 4<<20-l.b.Len())])
	}
	return len(p), nil
}

var (
	reName     = `^[A-Za-z0-9][A-Za-z0-9 ._@'-]{0,79}$`
	reID       = `^[A-Za-z0-9][A-Za-z0-9._@-]{0,79}$`
	reDomains  = `^[a-z0-9][a-z0-9.-]*(,[a-z0-9][a-z0-9.-]*)*$`
	reNetworks = `^[0-9a-f][0-9a-f.:/]*(,[0-9a-f][0-9a-f.:/]*)*$`
	reNames    = `^[A-Za-z0-9][A-Za-z0-9.:-]*(,[A-Za-z0-9][A-Za-z0-9.:-]*)*$`
	rePorts    = `^(infra|web|[0-9]{1,5}(-[0-9]{1,5})?(,[0-9]{1,5}(-[0-9]{1,5})?)*)$`
	rePackages = `^[A-Za-z0-9][A-Za-z0-9.:+_-]*(,[A-Za-z0-9][A-Za-z0-9.:+_-]*)*$`
	reYes      = `^(oui|non)$`
)

func pm(name, label, kind, pattern, help string) Param {
	return Param{Name: name, Label: label, Kind: kind, Pattern: pattern, Help: help, re: regexp.MustCompile(pattern)}
}

func base(args ...string) []string { return args }

// Actions is the catalogue.
var Actions = []Action{
	{ID: "trust.ca.init", Title: "Créer l'autorité interne", Role: RoleAdmin,
		Explain: "Crée l'autorité de certification interne de GHOST, limitée aux domaines et aux réseaux donnés (contrainte de noms) : elle signera le certificat de la console et ceux des agents.",
		Params:  []Param{pm("org", "Organisation", "text", reName, ""), pm("domains", "Domaines internes", "text", reDomains, "ex. ghost.labo"), pm("ranges", "Réseaux couverts", "network", reNetworks, "ex. 192.168.48.0/24")},
		build: func(a ActionEnv, p map[string]string) (string, []string, error) {
			return "ghost-trust", base("ca", "init", "-dir", filepath.Join(a.Data, "ca"), "-org", p["org"], "-domains", p["domains"], "-ranges", p["ranges"]), nil
		}},
	{ID: "trust.ca.issue", Title: "Émettre le certificat de la console", Role: RoleAdmin,
		Explain: "Émet, par l'autorité interne, un certificat de 90 jours pour les noms et adresses de la console. Redémarrer la console avec -cert et -key pour l'utiliser.",
		Params:  []Param{pm("names", "Noms et adresses", "text", reNames, "ex. ghost.labo,192.168.48.129")},
		build: func(a ActionEnv, p map[string]string) (string, []string, error) {
			return "ghost-trust", base("ca", "issue", "-dir", filepath.Join(a.Data, "ca"), "-names", p["names"], "-days", "90", "-out", filepath.Join(a.Data, "console-tls")), nil
		}},
	{ID: "bases.update", Title: "Mettre à jour les bases (OSV, KEV, EPSS, NVD, CSAF)", Role: RoleAdmin, Network: true,
		Explain: "Télécharge et vérifie les bases de vulnérabilités et de veille, avec retour arrière automatique en cas de base invalide (programme ghost-updater). Demande un accès à Internet.",
		build: func(a ActionEnv, _ map[string]string) (string, []string, error) {
			if os.Getenv("GHOST_UPDATER_TRUST") == "" {
				return "", nil, errors.New("mise à jour des bases indisponible : aucun éditeur de bases signées n'est configuré (GHOST_UPDATER_TRUST et GHOST_UPDATER_MIRROR dans /etc/ghost/INSTANCE/console-secrets.env). En attendant, « Interroger OSV pour des paquets » fournit les CVE")
			}
			return "ghost-updater", base("once", "-workspace", a.Workspace), nil
		}},
	{ID: "bases.cve", Title: "Interroger OSV pour des paquets", Role: RoleAnalyst, Network: true,
		Explain: "Construit le jeu de données CVE (ghost.cvedata.v1) que l'évaluation réseau utilise, pour une liste de paquets.",
		Params:  []Param{pm("packages", "Paquets (écosystème:nom)", "text", rePackages, "ex. Debian:openssl,PyPI:django")},
		build: func(a ActionEnv, p map[string]string) (string, []string, error) {
			return "ghostd", base("cve", "update", "-out", filepath.Join(a.Data, "cvedata.json"), "-packages", p["packages"]), nil
		}},
	{ID: "bases.distro", Title: "Télécharger la base d'une distribution", Role: RoleAdmin, Network: true,
		Explain: "Télécharge les vulnérabilités connues d'une distribution (OSV, quelques minutes) : le relevé des machines les compare aux paquets installés. Le nom exact est donné par le relevé, ex. Ubuntu:24.04:LTS ou Debian:12.",
		Params:  []Param{pm("ecosystem", "Distribution", "text", `^(Debian|Ubuntu|Alpine|AlmaLinux|Rocky Linux|Red Hat|openSUSE|SUSE):[A-Za-z0-9.:_-]{1,40}$`, "ex. Ubuntu:24.04:LTS")},
		build: func(a ActionEnv, p map[string]string) (string, []string, error) {
			return "ghost-pkgvuln", base("update", "-ecosystem", p["ecosystem"], "-out", filepath.Join(a.Workspace, "pkgdb")), nil
		}},
	{ID: "assess", Title: "Évaluer le réseau", Role: RoleAnalyst,
		Explain: "Découverte des machines, de leurs services et de leurs versions (niveau 2, lecture seule), sur des réseaux confirmés dans l'assistant de premier lancement. Le résultat est versé dans la console.",
		Params: []Param{pm("range", "Réseau", "network", reNetworks, "dans les réseaux confirmés"), pm("ports", "Ports", "text", rePorts, "infra (57 ports), web, ou une liste"),
			pm("confirm", "Je confirme que ce réseau m'appartient ou que j'ai l'autorisation de l'évaluer", "bool", reYes, "")},
		build: func(a ActionEnv, p map[string]string) (string, []string, error) {
			if p["confirm"] != "oui" {
				return "", nil, errors.New("l'évaluation demande la confirmation de l'autorisation")
			}
			args := base("assess", "-i-own-this-network", "-operator", a.User, "-range", p["range"], "-data", filepath.Join(a.Data, "assess"), "-format", "json", "-out", filepath.Join(a.JobDir, "assess.json"), "-inventory", a.Inventory)
			if p["ports"] != "" {
				args = append(args, "-ports", p["ports"])
			}
			if _, err := os.Stat(filepath.Join(a.Data, "cvedata.json")); err == nil {
				args = append(args, "-cve", filepath.Join(a.Data, "cvedata.json"))
			}
			return "ghostd", args, nil
		}},
	{ID: "autorun.prepare", Title: "Préparer les contrôles web (niveau 3)", Role: RoleAnalyst,
		Explain: "Prépare, sous le mandat déclaré par « ghost-perimetre », les contrôles web d'une machine du périmètre : en-têtes de sécurité, fichiers exposés (/.git, /.env…), pages d'administration. Rien n'est lancé : chaque demande attend l'approbation.",
		Params: []Param{pm("mandate", "Mandat", "text", reID, "ex. m-labo"), pm("targets", "Machine(s) du périmètre", "text", reNames, "ex. 10.66.0.40"),
			pm("ports", "Ports web", "text", `^[0-9]{1,5}(,[0-9]{1,5}){0,7}$`, "ex. 80 ou 3000,8080")},
		build: func(a ActionEnv, p map[string]string) (string, []string, error) {
			args := autorunArgs(a, p)
			raw, _ := json.Marshal(p)
			if err := os.WriteFile(filepath.Join(a.Data, "autorun-"+p["mandate"]+".params.json"), raw, 0o600); err != nil {
				return "", nil, err
			}
			return "ghostd", append(args, "-prepare"), nil
		}},
	{ID: "approval.present", Title: "Voir les demandes en attente", Role: RoleReader,
		Explain: "Affiche exactement ce qui sera fait pour chaque demande en attente d'approbation.",
		run: func(s *Server, r *http.Request, a ActionEnv, _ map[string]string) (any, error) {
			return eachPending(s, r, a, func(f string) []string {
				return []string{"approval", "present", "-data", a.Data, "-sock", a.Sock, "-in", f}
			})
		}},
	{ID: "approval.approve", Title: "Approuver les demandes en attente", Role: RoleAnalyst,
		Explain: "Approuve, au nom de l'utilisateur connecté, toutes les demandes en attente (chaque approbateur approuve avec son propre compte ; GHOST n'approuve jamais à sa place). Lisez-les d'abord avec « Voir les demandes en attente ».",
		Params:  []Param{pm("reason", "Motif", "text", reName, "ex. contrôles prévus avec le client")},
		run: func(s *Server, r *http.Request, a ActionEnv, p map[string]string) (any, error) {
			return eachPending(s, r, a, func(f string) []string {
				return []string{"approval", "approve", "-data", a.Data, "-sock", a.Sock, "-in", f, "-as", a.User, "-reason", p["reason"]}
			})
		}},
	{ID: "autorun.resume", Title: "Lancer les contrôles approuvés", Role: RoleAnalyst,
		Explain: "Soumet au démon les demandes approuvées, telles quelles : le point de décision revérifie mandat, campagne et approbations. Les constats arrivent dans Résultats.",
		Params:  []Param{pm("mandate", "Mandat", "text", reID, "ex. m-labo")},
		build: func(a ActionEnv, p map[string]string) (string, []string, error) {
			raw, err := os.ReadFile(filepath.Join(a.Data, "autorun-"+p["mandate"]+".params.json")) // #nosec G304 -- written by autorun.prepare
			if err != nil {
				return "", nil, errors.New("aucune préparation pour ce mandat : lancez d'abord « Préparer les contrôles web »")
			}
			var prep map[string]string
			if json.Unmarshal(raw, &prep) != nil {
				return "", nil, errors.New("préparation illisible : préparez à nouveau")
			}
			files := pendingRequests(a.Data)
			if len(files) == 0 {
				return "", nil, errors.New("aucune demande en attente : préparez puis faites approuver")
			}
			return "ghostd", append(autorunArgs(a, prep), "-resume", strings.Join(files, ","), "-format", "json", "-out", filepath.Join(a.JobDir, "assess.json")), nil
		}},
	{ID: "vault.add", Title: "Confier un accès en lecture (coffre)", Role: RoleAdmin,
		Explain: "Enregistre un compte en lecture seule dans le coffre chiffré (Argon2id, AES-256-GCM), limité aux réseaux indiqués. Le secret n'est ni journalisé ni conservé par la console : il est remis au démon puis effacé.",
		Params: []Param{pm("id", "Nom de l'accès", "text", reID, "ex. ssh-serveurs"), pm("kind", "Type", "text", `^(ssh|winrm|snmpv3|hypervisor|directory|api_token)$`, "ssh, winrm, snmpv3, hypervisor, directory ou api_token"),
			pm("scope", "Réseaux autorisés", "network", reNetworks, "ex. 10.0.0.0/24"), pm("user", "Compte", "text", `^[A-Za-z0-9][A-Za-z0-9._@\\-]{0,79}$|^$`, "vide pour un jeton"),
			pm("platform", "Plateforme (hyperviseur)", "text", `^(proxmox|vsphere)?$`, "proxmox ou vsphere"),
			pm("secret", "Secret (mot de passe, jeton ; SNMPv3 : clé d'authentification:clé de chiffrement)", "secret", "", ""),
			pm("sshkey", "Clé privée SSH (fichier, à la place du mot de passe)", "optfile", "", ""),
			pm("ca", "Autorité du serveur (PEM, WinRM et hyperviseurs)", "optfile", "", "")},
		build: func(a ActionEnv, p map[string]string) (string, []string, error) {
			args := base("vault", "add", "-path", filepath.Join(a.Data, "vault.json"), "-id", p["id"], "-kind", p["kind"], "-scope", p["scope"], "-label", p["id"])
			if p["secret"] != "" {
				args = append(args, "-secret-file", filepath.Join(a.JobDir, "secret"))
			} else if p["sshkey"] == "" {
				return "", nil, errors.New("donnez un mot de passe ou une clé privée SSH")
			}
			if p["user"] != "" {
				args = append(args, "-user", p["user"])
			}
			if p["platform"] != "" {
				args = append(args, "-platform", p["platform"])
			}
			if p["ca"] != "" {
				args = append(args, "-ca-file", filepath.Join(a.JobDir, "ca"))
			}
			if p["sshkey"] != "" {
				args = append(args, "-key-file", filepath.Join(a.JobDir, "sshkey"))
			}
			return "ghostd", args, nil
		}},
	{ID: "vault.del", Title: "Supprimer un accès du coffre", Role: RoleAdmin,
		Explain: "Retire un accès du coffre (par exemple un accès en double ou au mot de passe erroné). Pour corriger un mot de passe, il suffit aussi d'enregistrer de nouveau l'accès sous le même nom.",
		Params:  []Param{pm("id", "Nom de l'accès", "text", reID, "ex. ssh-lnx1")},
		build: func(a ActionEnv, p map[string]string) (string, []string, error) {
			return "ghostd", base("vault", "del", "-path", filepath.Join(a.Data, "vault.json"), "-id", p["id"]), nil
		}},
	{ID: "vault.list", Title: "Lister les accès du coffre", Role: RoleAdmin,
		Explain: "Noms, types et portées des accès enregistrés ; jamais les secrets.",
		build: func(a ActionEnv, _ map[string]string) (string, []string, error) {
			return "ghostd", base("vault", "list", "-path", filepath.Join(a.Data, "vault.json")), nil
		}},
	{ID: "collect.run", Title: "Relever les machines avec les accès du coffre", Role: RoleAnalyst,
		Explain: "Un cycle de collecte en lecture seule (SSH, WinRM, SNMPv3, hyperviseurs) sur les machines de l'inventaire couvertes par un accès ; chaque connexion est journalisée avant d'être ouverte.",
		build: func(a ActionEnv, _ map[string]string) (string, []string, error) {
			return "ghostd", base("collect", "-data", a.Data, "-once", "-operator", a.User, "-inventory", a.Inventory, "-exports", filepath.Join(a.JobDir, "exports")), nil
		}},
	{ID: "listen.run", Title: "Écouter le réseau local (passif)", Role: RoleAnalyst,
		Explain: "Apprend les machines du segment en écoutant seulement ARP, DHCP, mDNS et LLDP : aucune trame envoyée. Le démon doit avoir le droit CAP_NET_RAW.",
		Params:  []Param{pm("iface", "Interface", "text", `^[A-Za-z0-9][A-Za-z0-9._@-]{0,15}$`, "ex. eth0"), pm("duration", "Durée", "text", `^([1-9]|[1-5][0-9]|60)m$`, "1m à 60m")},
		build: func(a ActionEnv, p map[string]string) (string, []string, error) {
			if !canCapture() {
				return "", nil, errors.New("écoute passive indisponible : la console n'a pas le droit de capture réseau (CAP_NET_RAW), volontairement, car elle est exposée au réseau. La découverte active (« Évaluer le réseau ») trouve les mêmes machines")
			}
			return "ghostd", base("listen", "-data", a.Data, "-iface", p["iface"], "-duration", p["duration"], "-operator", a.User, "-inventory", a.Inventory), nil
		}},
	{ID: "agent.install", Title: "Créer et installer un agent Apicu", Role: RoleAdmin,
		Explain: "Enregistre un agent, publie sa politique de protection initiale et génère la commande d'installation avec son jeton (affiché une seule fois, à copier).",
		Params:  []Param{pm("id", "Nom de l'agent", "text", `^[a-z0-9][a-z0-9-]{1,40}$`, "ex. web-labo"), pm("upstream", "Service protégé", "text", `^https?://[A-Za-z0-9.:-]+(/.*)?$`, "ex. http://127.0.0.1:8080"), pm("hub", "Adresse du hub", "text", `^https://[A-Za-z0-9.:-]+$`, "ex. https://192.168.48.129:8443")},
		run: func(s *Server, _ *http.Request, _ ActionEnv, p map[string]string) (any, error) {
			tok, err := s.w.Hub().NewAgentToken(p["id"])
			if err != nil {
				return nil, err
			}
			cfg := map[string]any{"agent": p["id"], "saas": p["hub"], "token_file": "/etc/ghost-apicu/token", "trusted_keys": "/etc/ghost-apicu/apicu.pub.pem", // #nosec G101 -- not a credential: a label, a probe pattern or a file path
				"state_dir": "/var/lib/ghost-apicu", "upstream": p["upstream"], "listen_http": ":80"}
			// The policy key and, when the console serves its own
			// certificate, the hub's TLS authority go in the command: both
			// are public, and without them the agent cannot trust the hub.
			key, err := s.w.ApicuPublicKey()
			if err != nil {
				return nil, err
			}
			pub, err := audit.MarshalPublicKeyPEM(key)
			if err != nil {
				return nil, err
			}
			files := "sudo tee /etc/ghost-apicu/apicu.pub.pem >/dev/null <<'EOF'\n" + strings.TrimSpace(string(pub)) + "\nEOF\n"
			if ca, err := s.consoleAuthority(); err == nil {
				cfg["saas_ca"] = "/etc/ghost-apicu/hub-ca.pem"
				files += "sudo tee /etc/ghost-apicu/hub-ca.pem >/dev/null <<'EOF'\n" + strings.TrimSpace(string(ca)) + "\nEOF\n"
			}
			cj, _ := json.MarshalIndent(cfg, "", "  ")
			sum, err := agentBinarySum()
			if err != nil {
				return nil, err
			}
			hub := strings.TrimRight(p["hub"], "/")
			cacert := ""
			if _, ok := cfg["saas_ca"]; ok {
				cacert = "--cacert /etc/ghost-apicu/hub-ca.pem "
			}
			cmd := "# À copier et exécuter en entier sur la machine à protéger (pas sur le serveur GHOST).\n" +
				"set -e\n" +
				"sudo install -d -m 0750 /etc/ghost-apicu /var/lib/ghost-apicu\n" +
				files +
				"curl -fsS " + cacert + hub + "/api/demo >/dev/null || { echo \"GHOST injoignable depuis cette machine : autorisez son réseau sur le pare-feu de GHOST\"; exit 1; }\n" +
				"curl -fsS " + cacert + "-o /tmp/ghost-apicu " + hub + "/download/ghost-apicu\n" +
				"echo '" + sum + "  /tmp/ghost-apicu' | sha256sum -c --quiet\n" +
				"sudo install -m 0755 /tmp/ghost-apicu /usr/local/bin/ghost-apicu && rm -f /tmp/ghost-apicu\n" +
				"printf '%s' '" + tok + "' | sudo tee /etc/ghost-apicu/token >/dev/null && sudo chmod 0600 /etc/ghost-apicu/token\n" +
				"sudo tee /etc/ghost-apicu/agent.json >/dev/null <<'EOF'\n" + string(cj) + "\nEOF\n" +
				"sudo tee /etc/systemd/system/ghost-apicu.service >/dev/null <<'EOF'\n" +
				"[Unit]\nDescription=GHOST Apicu agent\nAfter=network-online.target\n[Service]\nExecStart=/usr/local/bin/ghost-apicu -config /etc/ghost-apicu/agent.json\nRestart=on-failure\n[Install]\nWantedBy=multi-user.target\nEOF\n" +
				"sudo systemctl daemon-reload && sudo systemctl enable --now ghost-apicu\n" +
				"echo \"Agent installé : le service protégé est maintenant servi sur le port 80 de cette machine.\""
			return map[string]string{
				"note":    "À FAIRE : copiez tout le bloc ci-dessous et exécutez-le sur la machine à protéger (ex. lnx), pas sur le serveur GHOST. Il télécharge l'agent depuis GHOST, vérifie son empreinte et le démarre ; l'agent apparaît ensuite dans Surveiller › Supervision. Le jeton n'est affiché qu'une fois. Le port 80 de la machine protégée doit être ouvert (ex. sudo ufw allow 80/tcp).",
				"install": cmd,
				"token":   tok,
			}, nil
		}},
}

func actionByID(id string) (Action, bool) {
	for _, a := range Actions {
		if a.ID == id {
			return a, true
		}
	}
	return Action{}, false
}

// Job is one run of an action.
type Job struct {
	ID       string            `json:"id"`
	Action   string            `json:"action"`
	User     string            `json:"user"`
	Params   map[string]string `json:"params"`
	Started  string            `json:"started"`
	Ended    string            `json:"ended,omitempty"`
	State    string            `json:"state"` // en cours, réussi, échec
	Code     int               `json:"code"`
	Output   string            `json:"output,omitempty"`
	Errors   string            `json:"errors,omitempty"`
	Result   any               `json:"result,omitempty"`
	Imported string            `json:"imported,omitempty"`
}

type jobs struct {
	mu sync.Mutex
	m  map[string]*Job
}

func (j *jobs) list() []Job {
	j.mu.Lock()
	defer j.mu.Unlock()
	var out []Job
	for _, x := range j.m {
		out = append(out, *x)
	}
	sort.Slice(out, func(a, b int) bool { return out[a].Started > out[b].Started })
	return out
}

// validate checks every parameter of an action against its pattern.
func (a Action) validate(p map[string]string) error {
	for k := range p {
		ok := false
		for _, x := range a.Params {
			ok = ok || x.Name == k
		}
		if !ok {
			return fmt.Errorf("paramètre inconnu : %s", k)
		}
	}
	for _, x := range a.Params {
		v := p[x.Name]
		if x.Kind == "file" {
			if v == "" || len(v) > 4<<20 {
				return fmt.Errorf("%s : fichier requis (4 Mo au plus)", x.Label)
			}
			continue
		}
		if x.Kind == "secret" || x.Kind == "optfile" {
			if len(v) > 64<<10 {
				return fmt.Errorf("%s : trop long", x.Label)
			}
			continue
		}
		if v == "" && x.Name == "ports" {
			continue
		}
		if !x.re.MatchString(v) {
			return fmt.Errorf("%s : valeur refusée", x.Label)
		}
		if x.Kind == "network" {
			for _, n := range strings.Split(v, ",") {
				if _, err := netip.ParsePrefix(n); err != nil {
					if _, err := netip.ParseAddr(n); err != nil {
						return fmt.Errorf("%s : %q n'est pas un réseau", x.Label, n)
					}
				}
			}
		}
	}
	return nil
}

// canCapture tells whether this process may open a raw socket (CAP_NET_RAW,
// capability 13, in its effective set). The installed console has no
// capability on purpose; a laboratory run as root has it.
func canCapture() bool {
	raw, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return false
	}
	for _, l := range strings.Split(string(raw), "\n") {
		if v, ok := strings.CutPrefix(l, "CapEff:"); ok {
			var caps uint64
			if _, err := fmt.Sscanf(strings.TrimSpace(v), "%x", &caps); err != nil {
				return false
			}
			return caps&(1<<13) != 0
		}
	}
	return false
}

// agentBinary is the Apicu agent the console hands to protected machines:
// the one installed next to the console.
func agentBinary() string {
	if p := os.Getenv("GHOST_APICU_BINARY"); p != "" {
		return p
	}
	if exe, err := os.Executable(); err == nil {
		return filepath.Join(filepath.Dir(exe), "ghost-apicu")
	}
	return "/usr/local/bin/ghost-apicu"
}

func agentBinarySum() (string, error) {
	f, err := os.Open(agentBinary())
	if err != nil {
		return "", errors.New("programme de l'agent Apicu absent du serveur GHOST : réinstallez GHOST avec une version à jour")
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// autorunArgs are the level 3 web checks of a prepared campaign; the same
// arguments are given when the approved requests are resumed.
func autorunArgs(a ActionEnv, p map[string]string) []string {
	campaign := "c-" + strings.TrimPrefix(p["mandate"], "m-")
	return []string{"autorun", "-data", a.Data, "-sock", a.Sock, "-mandate", p["mandate"], "-as", a.User, "-targets", p["targets"],
		"-max-level", "L3", "-campaign", campaign, "-campaign-techniques", "exposed-resource-check,web-exposure-check",
		"-ports", p["ports"], "-scheme", "http", "-rate", "4", "-run-id", "web-" + p["mandate"],
		"-active-paths", "/.git/config,/.env,/admin/,/backup/,/server-status,/phpinfo.php", "-web-paths", "/,/admin/,/login"}
}

// pendingRequests lists the requests saved by a preparation.
func pendingRequests(dir string) []string {
	files, _ := filepath.Glob(filepath.Join(dir, "autorun-attente-*.json"))
	sort.Strings(files)
	return files
}

// eachPending runs one ghostd command per pending request and returns
// their combined output.
func eachPending(s *Server, r *http.Request, a ActionEnv, args func(string) []string) (any, error) {
	files := pendingRequests(a.Data)
	if len(files) == 0 {
		return nil, errors.New("aucune demande en attente : lancez d'abord « Préparer les contrôles web »")
	}
	if s.cfg.Assistant.Runner == nil {
		return nil, errors.New("exécution des actions non configurée")
	}
	var b strings.Builder
	failed := 0
	for _, f := range files {
		out, errb, code, err := s.cfg.Assistant.Runner.Run(r.Context(), "ghostd", args(f), a.Data)
		fmt.Fprintf(&b, "— %s\n%s", strings.TrimSuffix(strings.TrimPrefix(filepath.Base(f), "autorun-attente-"), ".json"), out)
		if err != nil || code != 0 {
			failed++
			fmt.Fprintf(&b, "refusé : %s %v\n", strings.TrimSpace(string(errb)), errOrEmpty(err))
		}
		b.WriteString("\n")
	}
	if failed == len(files) {
		return nil, errors.New(strings.TrimSpace(b.String()))
	}
	return map[string]string{"message": fmt.Sprintf("%d demande(s) traitée(s)", len(files)-failed), "output": b.String()}, nil
}

func errOrEmpty(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// consoleAuthority is what an agent must trust to reach this console: the
// authority beside the certificate served (installer layout: tls/ca.crt),
// else the certificate itself (self-signed), else the workspace's own.
func (s *Server) consoleAuthority() ([]byte, error) {
	var paths []string
	if s.cfg.CertFile != "" {
		paths = append(paths, filepath.Join(filepath.Dir(s.cfg.CertFile), "ca.crt"), s.cfg.CertFile)
	}
	paths = append(paths, s.w.path("keys", "console.crt"))
	for _, p := range paths {
		if b, err := os.ReadFile(p); err == nil { // #nosec G304 -- the console's own TLS files
			return b, nil
		}
	}
	return nil, os.ErrNotExist
}
