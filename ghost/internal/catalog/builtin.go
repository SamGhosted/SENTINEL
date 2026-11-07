package catalog

import "github.com/SamGhosted/SENTINEL/ghost/internal/model"

// builtin is the curated starting catalogue. The Engine/EngineTechnique strings
// mirror the engines' Name/Technique constants and are cross-checked against
// them in the tests, so a "covered" entry cannot claim an engine that does not
// exist or does not perform it. Entries with no engine are declared gaps.
var builtin = []Technique{
	// --- Covered by a current engine ---
	{
		ID: "dns-records-review", Title: "Review of public DNS records", Domain: DomainNetwork, Level: model.L1,
		Observable: "offline analysis of already-public DNS records; no traffic to the target",
		Refs:       []Ref{{FrameworkATTCK, "T1590"}, {FrameworkPTES, "intelligence-gathering"}},
		Engine:     "passive", EngineTechnique: "dns-records",
	},
	{
		ID: "http-headers-review", Title: "Review of published HTTP headers", Domain: DomainApplication, Level: model.L1,
		Observable: "offline analysis of published HTTP response headers; no traffic to the target",
		Refs:       []Ref{{FrameworkATTCK, "T1592"}, {FrameworkPTES, "intelligence-gathering"}},
		Engine:     "passive", EngineTechnique: "http-headers",
	},
	{
		ID: "public-certificate-review", Title: "Review of a public TLS certificate", Domain: DomainCrypto, Level: model.L1,
		Observable: "offline analysis of a public certificate; no connection",
		Refs:       []Ref{{FrameworkWSTG, "WSTG-CRYP-01"}, {FrameworkPTES, "intelligence-gathering"}},
		Engine:     "passive", EngineTechnique: "certificate",
	},
	{
		ID: "crypto-inventory", Title: "Cryptographic inventory and post-quantum readiness", Domain: DomainCrypto, Level: model.L1,
		Observable: "analysis of a certificate chain already held or public; no connection",
		Refs:       []Ref{{FrameworkWSTG, "WSTG-CRYP-01"}, {FrameworkPTES, "vulnerability-analysis"}},
		Engine:     "cbom", EngineTechnique: "certificate-analysis",
	},
	{
		ID: "tls-configuration-inventory", Title: "TLS configuration inventory", Domain: DomainCrypto, Level: model.L2,
		Observable: "a few short TLS handshakes per port, no application data, paced by the token",
		Refs:       []Ref{{FrameworkWSTG, "WSTG-CRYP-01"}, {FrameworkPTES, "vulnerability-analysis"}},
		Engine:     "cbom", EngineTechnique: "tls-inventory",
	},
	{
		ID: "network-service-discovery", Title: "Network service discovery (surface)", Domain: DomainNetwork, Level: model.L2,
		Observable: "one short TCP connection per address and port; banner read or TLS handshake, no request",
		Refs:       []Ref{{FrameworkATTCK, "T1046"}, {FrameworkPTES, "intelligence-gathering"}},
		Engine:     "discovery", EngineTechnique: "surface-discovery",
	},
	{
		ID: "exposed-resource-check", Title: "Confirmation of a publicly reachable resource", Domain: DomainApplication, Level: model.L3,
		Observable: "one benign GET per declared path; status line and headers only, body never read",
		Refs:       []Ref{{FrameworkATTCK, "T1595"}, {FrameworkWSTG, "WSTG-CONF-05"}, {FrameworkPTES, "vulnerability-analysis"}},
		Engine:     "active", EngineTechnique: "exposed-resource-check",
	},
	{
		ID: "sensitive-content-characterization", Title: "Characterisation of exposed sensitive content", Domain: DomainApplication, Level: model.L4,
		Observable: "up to 8 KiB of a declared path read to match declared markers, then discarded; only labels and a fingerprint kept",
		Refs:       []Ref{{FrameworkWSTG, "WSTG-CONF-04"}, {FrameworkPTES, "vulnerability-analysis"}},
		Engine:     "investigate", EngineTechnique: "resource-characterization",
	},
	{
		ID: "detection-coverage-replay", Title: "Detection-coverage replay of known techniques", Domain: DomainApplication, Level: model.L3,
		Observable: "one benign GET per declared technique; the trace left in the client's logs is the point, no payload",
		Refs:       []Ref{{FrameworkATTCK, "T1595"}, {FrameworkPTES, "vulnerability-analysis"}},
		Engine:     "detectcheck", EngineTechnique: "detection-replay",
	},
	{
		ID: "reversible-remediation", Title: "Reversible, approved remediation of a weakness", Domain: DomainInfrastructure, Level: model.L5,
		Observable: "one declared, reversible configuration change through the egress session, with a recorded rollback plan; response bodies never stored",
		Refs:       []Ref{{FrameworkPTES, "reporting"}},
		Engine:     "remediate", EngineTechnique: "reversible-config-change",
	},
	{
		ID: "identity-escalation-paths", Title: "Identity privilege-escalation path analysis", Domain: DomainIdentity, Level: model.L2,
		Observable: "offline analysis of a provided identity snapshot; no directory access",
		Refs:       []Ref{{FrameworkATTCK, "T1078"}, {FrameworkPTES, "vulnerability-analysis"}},
		Engine:     "idgraph", EngineTechnique: "identity-graph",
	},

	// --- Declared gaps (no engine yet) ---
	{
		ID: "service-version-fingerprinting", Title: "Service and version fingerprinting", Domain: DomainNetwork, Level: model.L2,
		Observable: "active probing to identify a service and its version",
		Refs:       []Ref{{FrameworkATTCK, "T1046"}, {FrameworkPTES, "intelligence-gathering"}},
	},
	{
		ID: "smb-share-enumeration", Title: "SMB share and host enumeration", Domain: DomainInfrastructure, Level: model.L3,
		Observable: "enumeration of exposed SMB shares and hosts",
		Refs:       []Ref{{FrameworkATTCK, "T1135"}, {FrameworkPTES, "intelligence-gathering"}},
	},
	{
		ID: "ldap-ad-enumeration", Title: "LDAP / Active Directory enumeration", Domain: DomainIdentity, Level: model.L3,
		Observable: "read-only enumeration of accounts and groups via a provided read account",
		Refs:       []Ref{{FrameworkATTCK, "T1087.002"}, {FrameworkPTES, "intelligence-gathering"}},
	},
	{
		ID: "kerberoasting", Title: "Kerberoasting (service-ticket request)", Domain: DomainIdentity, Level: model.L4,
		Observable: "request of service tickets whose offline analysis reveals weak service-account secrets",
		Refs:       []Ref{{FrameworkATTCK, "T1558.003"}, {FrameworkPTES, "exploitation"}},
	},
	{
		ID: "password-spraying", Title: "Authorized password spraying", Domain: DomainIdentity, Level: model.L3,
		Observable: "a small number of common passwords tried across accounts, within an agreed lockout budget",
		Refs:       []Ref{{FrameworkATTCK, "T1110.003"}, {FrameworkPTES, "exploitation"}},
	},
	{
		ID: "sql-injection", Title: "SQL injection testing", Domain: DomainApplication, Level: model.L3,
		Observable: "crafted inputs probing for database injection, benign by default",
		Refs:       []Ref{{FrameworkWSTG, "WSTG-INPV-05"}, {FrameworkATTCK, "T1190"}, {FrameworkPTES, "exploitation"}},
	},
	{
		ID: "cross-site-scripting", Title: "Cross-site scripting testing", Domain: DomainApplication, Level: model.L3,
		Observable: "crafted inputs probing for reflected or stored script injection",
		Refs:       []Ref{{FrameworkWSTG, "WSTG-INPV-01"}, {FrameworkPTES, "exploitation"}},
	},
	{
		ID: "server-side-request-forgery", Title: "Server-side request forgery testing", Domain: DomainApplication, Level: model.L4,
		Observable: "inputs probing whether the server can be induced to make requests on the tester's behalf",
		Refs:       []Ref{{FrameworkWSTG, "WSTG-INPV-19"}, {FrameworkATTCK, "T1190"}, {FrameworkPTES, "exploitation"}},
	},
	{
		ID: "broken-access-control", Title: "Authorization / access-control testing", Domain: DomainApplication, Level: model.L3,
		Observable: "requests checking whether one identity can reach another's resources or escalate",
		Refs:       []Ref{{FrameworkWSTG, "WSTG-ATHZ-02"}, {FrameworkPTES, "exploitation"}},
	},
	{
		ID: "authentication-testing", Title: "Authentication mechanism testing", Domain: DomainApplication, Level: model.L3,
		Observable: "checks of the authentication flow (credentials, lockout, recovery, MFA)",
		Refs:       []Ref{{FrameworkWSTG, "WSTG-ATHN-01"}, {FrameworkPTES, "vulnerability-analysis"}},
	},
	{
		ID: "api-testing", Title: "API and GraphQL testing", Domain: DomainApplication, Level: model.L3,
		Observable: "checks of API and GraphQL endpoints (authorization, injection, excessive exposure)",
		Refs:       []Ref{{FrameworkWSTG, "WSTG-APIT-01"}, {FrameworkPTES, "vulnerability-analysis"}},
	},
	{
		ID: "cloud-iam-review", Title: "Cloud IAM review", Domain: DomainCloud, Level: model.L2,
		Observable: "read-only enumeration of cloud identities, roles and policies via a provided read role",
		Refs:       []Ref{{FrameworkATTCK, "T1526"}, {FrameworkPTES, "vulnerability-analysis"}},
	},
	{
		ID: "cloud-storage-exposure", Title: "Cloud storage exposure review", Domain: DomainCloud, Level: model.L2,
		Observable: "read-only review of cloud storage access policies for public or over-broad exposure",
		Refs:       []Ref{{FrameworkATTCK, "T1530"}, {FrameworkPTES, "vulnerability-analysis"}},
	},
	{
		ID: "container-k8s-review", Title: "Container and Kubernetes review", Domain: DomainCloud, Level: model.L3,
		Observable: "read-only review of container and orchestrator configuration and exposure",
		Refs:       []Ref{{FrameworkATTCK, "T1613"}, {FrameworkPTES, "vulnerability-analysis"}},
	},
	{
		ID: "host-hardening-review", Title: "Authenticated host hardening review", Domain: DomainInfrastructure, Level: model.L2,
		Observable: "authenticated configuration review of a host against a hardening baseline",
		Refs:       []Ref{{FrameworkPTES, "vulnerability-analysis"}},
	},
	{
		ID: "lateral-movement", Title: "Controlled lateral-movement validation", Domain: DomainInfrastructure, Level: model.L5,
		Observable: "controlled, reversible use of an already-obtained access to reach a declared next host (D23 option B)",
		Refs:       []Ref{{FrameworkATTCK, "T1021"}, {FrameworkPTES, "post-exploitation"}},
	},
	{
		ID: "privilege-escalation-validation", Title: "Controlled privilege-escalation validation", Domain: DomainInfrastructure, Level: model.L5,
		Observable: "controlled, reversible proof that a weakness grants higher privilege, to the minimal extent that demonstrates it (D23 option B)",
		Refs:       []Ref{{FrameworkATTCK, "T1068"}, {FrameworkPTES, "exploitation"}},
	},
}
