// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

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

	{
		ID: "service-version-fingerprinting", Title: "Service and version fingerprinting", Domain: DomainNetwork, Level: model.L2,
		Observable: "one short TCP connection per address and port; greeting read, one minimal HEAD request (Server header only) or TLS handshake; read-only, no credentials",
		Refs:       []Ref{{FrameworkATTCK, "T1046"}, {FrameworkPTES, "intelligence-gathering"}},
		Engine:     "fingerprint", EngineTechnique: "service-fingerprint",
	},
	{
		ID: "security-headers-review", Title: "Security-header hardening review of declared endpoints", Domain: DomainApplication, Level: model.L3,
		Observable: "one idempotent GET per declared path; headers reviewed, a bounded part of the body examined and never stored",
		Refs:       []Ref{{FrameworkWSTG, "WSTG-CONF-07"}, {FrameworkPTES, "vulnerability-analysis"}},
		Engine:     "webcheck", EngineTechnique: "web-exposure-check",
	},
	{
		ID: "directory-listing-check", Title: "Directory-listing exposure check", Domain: DomainApplication, Level: model.L3,
		Observable: "one idempotent GET per declared path; directory-index signature only, body never stored",
		Refs:       []Ref{{FrameworkWSTG, "WSTG-CONF-04"}, {FrameworkPTES, "vulnerability-analysis"}},
		Engine:     "webcheck", EngineTechnique: "web-exposure-check",
	},
	{
		ID: "open-redirect-check", Title: "Open-redirect check on declared parameters", Domain: DomainApplication, Level: model.L3,
		Observable: "one idempotent GET per declared parameter pointed at a non-resolving witness domain; the redirect is never followed",
		Refs:       []Ref{{FrameworkWSTG, "WSTG-CLNT-04"}, {FrameworkPTES, "vulnerability-analysis"}},
		Engine:     "webcheck", EngineTechnique: "web-exposure-check",
	},
	{
		ID: "output-encoding-check", Title: "Output-encoding hygiene check on declared parameters", Domain: DomainApplication, Level: model.L3,
		Observable: "one idempotent GET per declared parameter carrying an inert witness value (no markup); only whether it is echoed unencoded is kept",
		Refs:       []Ref{{FrameworkWSTG, "WSTG-INPV-01"}, {FrameworkPTES, "vulnerability-analysis"}},
		Engine:     "webcheck", EngineTechnique: "web-exposure-check",
	},
	{
		ID: "error-disclosure-check", Title: "Verbose error-disclosure check on declared parameters", Domain: DomainApplication, Level: model.L3,
		Observable: "one idempotent GET per declared parameter carrying a benign malformed value; error-signature labels only, no extraction",
		Refs:       []Ref{{FrameworkWSTG, "WSTG-ERRH-01"}, {FrameworkPTES, "vulnerability-analysis"}},
		Engine:     "webcheck", EngineTechnique: "web-exposure-check",
	},

	// --- Declared gaps (no engine yet) ---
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
		ID: "host-hardening-review", Title: "Local host hardening review", Domain: DomainInfrastructure, Level: model.L2,
		Observable: "read-only review of the local machine against a short list of basic hardening checks (listeners, sensitive file permissions, administrator accounts, remote administrator login); file content never recorded",
		Refs:       []Ref{{FrameworkPTES, "vulnerability-analysis"}},
		Engine:     "hostaudit", EngineTechnique: "host-inventory",
	},
	{
		ID: "host-inventory", Title: "Local host inventory", Domain: DomainInfrastructure, Level: model.L1,
		Observable: "read-only inventory of the local machine (system, interfaces, listening sockets and owners, processes, installed packages, local accounts); journaled before reading, no command line or file content recorded",
		Refs:       []Ref{{FrameworkATTCK, "T1082"}, {FrameworkATTCK, "T1049"}, {FrameworkATTCK, "T1518"}, {FrameworkPTES, "intelligence-gathering"}},
		Engine:     "hostaudit", EngineTechnique: "host-inventory",
	},
	{
		ID: "network-device-mapping", Title: "Network discovery and device mapping", Domain: DomainNetwork, Level: model.L2,
		Observable: "discovery of a mandated range then fingerprint of the ports found open on each answering host; every request through the guarded path, banners and handshakes only, paced by the token",
		Refs:       []Ref{{FrameworkATTCK, "T1046"}, {FrameworkATTCK, "T1018"}, {FrameworkPTES, "intelligence-gathering"}},
		Engine:     "netmap", EngineTechnique: "network-map",
	},
	{
		ID: "cve-correlation", Title: "Known-weakness (CVE) correlation", Domain: DomainInfrastructure, Level: model.L1,
		Observable: "offline matching of product and version found by the inventory against a CVE data set supplied as a file; no network access",
		Refs:       []Ref{{FrameworkPTES, "vulnerability-analysis"}},
		Engine:     "vuln", EngineTechnique: "cve-correlation",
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

	// --- Further declared gaps (R2 widening) ---
	{
		ID: "dns-zone-transfer-check", Title: "DNS zone transfer exposure check", Domain: DomainNetwork, Level: model.L3,
		Observable: "one zone-transfer request per declared name server; only whether the transfer is refused or allowed is recorded, not the zone content",
		Refs:       []Ref{{FrameworkATTCK, "T1590.002"}, {FrameworkPTES, "vulnerability-analysis"}},
	},
	{
		ID: "snmp-exposure-review", Title: "SNMP exposure review", Domain: DomainNetwork, Level: model.L3,
		Observable: "a read-only SNMP query per declared device with operator-declared community strings, within an agreed attempt budget; values not stored",
		Refs:       []Ref{{FrameworkATTCK, "T1602.001"}, {FrameworkPTES, "vulnerability-analysis"}},
	},
	{
		ID: "udp-service-discovery", Title: "UDP service discovery", Domain: DomainNetwork, Level: model.L2,
		Observable: "one harmless protocol question per declared UDP port (DNS root NS query, NTP client request, NetBIOS node status, SNMPv3 engine discovery without credentials, SSDP search, mDNS query) or an empty datagram; no credential, no write",
		Engine:     "udpdiscovery", EngineTechnique: "udp-service-discovery",
		Refs: []Ref{{FrameworkATTCK, "T1046"}, {FrameworkPTES, "intelligence-gathering"}},
	},
	{
		ID: "smtp-relay-check", Title: "Mail relay configuration check", Domain: DomainNetwork, Level: model.L3,
		Observable: "one SMTP session per declared server that checks whether relaying for external recipients is refused, without delivering any message",
		Refs:       []Ref{{FrameworkATTCK, "T1046"}, {FrameworkPTES, "vulnerability-analysis"}},
	},
	{
		ID: "network-segmentation-validation", Title: "Network segmentation validation", Domain: DomainInfrastructure, Level: model.L3,
		Observable: "connection attempts from a declared vantage point to declared targets in other segments, to confirm that the expected rules block them",
		Refs:       []Ref{{FrameworkATTCK, "T1046"}, {FrameworkPTES, "vulnerability-analysis"}},
	},
	{
		ID: "database-exposure-check", Title: "Database service exposure check", Domain: DomainInfrastructure, Level: model.L2,
		Observable: "one connection per declared database port to confirm whether the service is reachable from the vantage point; no authentication attempt",
		Refs:       []Ref{{FrameworkATTCK, "T1046"}, {FrameworkPTES, "vulnerability-analysis"}},
	},
	{
		ID: "remote-access-exposure-review", Title: "Remote-access service exposure review", Domain: DomainInfrastructure, Level: model.L2,
		Observable: "one connection per declared remote-administration port (SSH, RDP, VNC) to record reachability and announced protocol version; no login attempt",
		Refs:       []Ref{{FrameworkATTCK, "T1133"}, {FrameworkPTES, "vulnerability-analysis"}},
	},
	{
		ID: "patch-level-assessment", Title: "Authenticated patch-level assessment", Domain: DomainInfrastructure, Level: model.L2,
		Observable: "read-only inventory of installed software and update status on a host through a provided read account, compared with a vulnerability feed",
		Refs:       []Ref{{FrameworkATTCK, "T1592.002"}, {FrameworkPTES, "vulnerability-analysis"}},
	},
	{
		ID: "default-credentials-check", Title: "Documented default-account check", Domain: DomainIdentity, Level: model.L3,
		Observable: "a few documented vendor default accounts tried on a declared device, within an agreed lockout budget",
		Refs:       []Ref{{FrameworkATTCK, "T1078.001"}, {FrameworkPTES, "vulnerability-analysis"}},
	},
	{
		ID: "mfa-coverage-review", Title: "Multi-factor authentication coverage review", Domain: DomainIdentity, Level: model.L2,
		Observable: "read-only review of which accounts and applications enforce multi-factor authentication, through a provided read account",
		Refs:       []Ref{{FrameworkATTCK, "T1111"}, {FrameworkPTES, "vulnerability-analysis"}},
	},
	{
		ID: "stale-privileged-account-review", Title: "Stale and over-privileged account review", Domain: DomainIdentity, Level: model.L2,
		Observable: "read-only enumeration of dormant, shared or over-privileged accounts through a provided read account",
		Refs:       []Ref{{FrameworkATTCK, "T1078"}, {FrameworkPTES, "vulnerability-analysis"}},
	},
	{
		ID: "web-session-management", Title: "Web session management testing", Domain: DomainApplication, Level: model.L3,
		Observable: "requests checking session identifier attributes, expiry and invalidation on a declared test account",
		Refs:       []Ref{{FrameworkWSTG, "WSTG-SESS-01"}, {FrameworkPTES, "vulnerability-analysis"}},
	},
	{
		ID: "csrf-testing", Title: "Cross-site request forgery testing", Domain: DomainApplication, Level: model.L3,
		Observable: "benign requests checking whether state-changing forms enforce anti-forgery protections, on a declared test account",
		Refs:       []Ref{{FrameworkWSTG, "WSTG-SESS-05"}, {FrameworkPTES, "vulnerability-analysis"}},
	},
	{
		ID: "file-upload-handling", Title: "File upload handling review", Domain: DomainApplication, Level: model.L3,
		Observable: "upload of harmless marker files to a declared test endpoint to check type, size and storage controls",
		Refs:       []Ref{{FrameworkWSTG, "WSTG-BUSL-08"}, {FrameworkPTES, "vulnerability-analysis"}},
	},
	{
		ID: "business-logic-testing", Title: "Business logic testing", Domain: DomainApplication, Level: model.L3,
		Observable: "scripted sequences of valid requests checking that workflow and limit rules hold, on a declared test account",
		Refs:       []Ref{{FrameworkWSTG, "WSTG-BUSL-01"}, {FrameworkPTES, "vulnerability-analysis"}},
	},
	{
		ID: "cors-policy-review", Title: "Cross-origin resource sharing policy review", Domain: DomainApplication, Level: model.L2,
		Observable: "a few requests with declared Origin values to record which origins the server accepts; headers only",
		Refs:       []Ref{{FrameworkWSTG, "WSTG-CLNT-07"}, {FrameworkPTES, "vulnerability-analysis"}},
	},
	{
		ID: "cloud-network-exposure-review", Title: "Cloud network exposure review", Domain: DomainCloud, Level: model.L2,
		Observable: "read-only review of security groups, firewall rules and public addresses through a provided read role",
		Refs:       []Ref{{FrameworkATTCK, "T1580"}, {FrameworkPTES, "vulnerability-analysis"}},
	},
	{
		ID: "cloud-secrets-exposure-review", Title: "Cloud secrets and key hygiene review", Domain: DomainCloud, Level: model.L2,
		Observable: "read-only review of key age, rotation and secret-store policies through a provided read role; secret values never read",
		Refs:       []Ref{{FrameworkATTCK, "T1552"}, {FrameworkPTES, "vulnerability-analysis"}},
	},
	{
		ID: "cloud-logging-coverage-review", Title: "Cloud audit-logging coverage review", Domain: DomainCloud, Level: model.L2,
		Observable: "read-only review of whether audit logging is enabled, retained and protected, through a provided read role",
		Refs:       []Ref{{FrameworkATTCK, "T1685.002"}, {FrameworkPTES, "vulnerability-analysis"}},
	},
	{
		ID: "ssh-crypto-inventory", Title: "SSH algorithm inventory", Domain: DomainCrypto, Level: model.L2,
		Observable: "one SSH key-exchange negotiation per declared port to list offered algorithms; no authentication",
		Engine:     "sshaudit", EngineTechnique: "ssh-inventory",
		Refs: []Ref{{FrameworkWSTG, "WSTG-CRYP-01"}, {FrameworkPTES, "vulnerability-analysis"}},
	},
	{
		ID: "ldap-exposure-inventory", Title: "LDAP directory exposure inventory", Domain: DomainIdentity, Level: model.L2,
		Observable: "one anonymous, credential-less RootDSE query per declared port to read the directory's own advertised capabilities (versions, SASL mechanisms, StartTLS, naming contexts); nothing written",
		Engine:     "ldapaudit", EngineTechnique: "ldap-inventory",
		Refs: []Ref{{FrameworkATTCK, "T1087.002"}, {FrameworkPTES, "intelligence-gathering"}},
	},
	{
		ID: "smb-protocol-inventory", Title: "SMB protocol inventory", Domain: DomainNetwork, Level: model.L2,
		Observable: "one SMB2 and one legacy SMB1 negotiation per declared port to read the signing policy and SMBv1 reachability; no authentication",
		Engine:     "smbaudit", EngineTechnique: "smb-inventory",
		Refs: []Ref{{FrameworkATTCK, "T1557.001"}, {FrameworkPTES, "vulnerability-analysis"}},
	},
	{
		ID: "database-exposure-inventory", Title: "Database service exposure inventory", Domain: DomainInfrastructure, Level: model.L2,
		Observable: "the opening step of the database protocol only (MySQL greeting read, PostgreSQL SSLRequest, Redis PING) to read the announced version, TLS support and whether commands run unauthenticated; no login, no query",
		Engine:     "dbaudit", EngineTechnique: "database-inventory",
		Refs: []Ref{{FrameworkATTCK, "T1046"}, {FrameworkPTES, "vulnerability-analysis"}},
	},
	{
		ID: "snmp-default-community-check", Title: "SNMP default community check", Domain: DomainNetwork, Level: model.L3,
		Observable: "one SNMPv2c GET of sysDescr.0 with the factory-default community per declared port; read-only, never a SET or a walk; announced campaign required",
		Engine:     "snmpaudit", EngineTechnique: "snmp-default-community-check",
		Refs: []Ref{{FrameworkATTCK, "T1078.001"}, {FrameworkPTES, "vulnerability-analysis"}},
	},
	{
		ID: "certificate-transparency-review", Title: "Certificate transparency log review", Domain: DomainCrypto, Level: model.L1,
		Observable: "offline analysis of public certificate-transparency records for the declared domains; no traffic to the target",
		Refs:       []Ref{{FrameworkATTCK, "T1596.003"}, {FrameworkPTES, "intelligence-gathering"}},
	},
}
