# Couverture MITRE ATT&CK de GHOST

Chantier B48. Commande : `ghostd attack-coverage [-stix enterprise-attack.json] [-format json|md] [-out FICHIER]`.

- **Datée et versionnée** : date de production, commit de GHOST, version d'ATT&CK contre laquelle elle a été vérifiée.
- **Vérifiée** : avec `-stix` (le paquet officiel de MITRE), chaque identifiant utilisé par GHOST (catalogue, règles Blue, chasse, catalogue Red) est contrôlé ; un identifiant inconnu, révoqué ou déprécié, un nom ou une tactique qui ne correspond plus, une tactique ajoutée par MITRE, font échouer la commande.
- **Automatique** : le flux `ghost-attack.yml` vérifie chaque semaine contre la dernière version de MITRE ; chaque version publiée porte `ghost-vX.Y.Z-attack-coverage.json`, couvert par sa signature (B2).
- **Jamais une note de protection** : une technique listée a au moins une règle ou un moteur ; la qualité mesurée de la détection est publiée à part (B16). Les limites sont écrites dans chaque rapport.

## Mise à jour vers ATT&CK v20.1 (2 décembre 2026)

La première vérification a trouvé GHOST en retard sur ATT&CK v20 :
- 5 identifiants **révoqués** : T1070.001, T1070.002, T1562, T1562.002, T1562.008, remplacés par T1685, T1685.001, T1685.002, T1685.005, T1685.006 ;
- la tactique TA0005 renommée « Stealth » (« Defense Evasion » auparavant) ;
- la nouvelle tactique TA0112 « Defense Impairment » ;
- T1548 qui ne relève plus que de TA0004.

Tout est corrigé ; plus aucun écart.

## État au 2 décembre 2026

## Blue : 30 techniques couvertes par au moins une règle

| Tactique | Techniques |
|---|---|
| TA0043 Reconnaissance | 2 |
| TA0042 Resource Development | 0 |
| TA0001 Initial Access | 4 |
| TA0002 Execution | 2 |
| TA0003 Persistence | 5 |
| TA0004 Privilege Escalation | 3 |
| TA0005 Stealth | 1 |
| TA0112 Defense Impairment | 3 |
| TA0006 Credential Access | 5 |
| TA0007 Discovery | 1 |
| TA0008 Lateral Movement | 1 |
| TA0009 Collection | 1 |
| TA0011 Command and Control | 2 |
| TA0010 Exfiltration | 2 |
| TA0040 Impact | 4 |

| Technique | Règles |
|---|---|
| T1021 Remote Services | auth.new-host.account |
| T1041 Exfiltration Over C2 Channel | network.outbound-volume.source |
| T1046 Network Service Discovery | network.internal-scan.source, network.many-ports.source |
| T1048 Exfiltration Over Alternative Protocol | network.outbound-volume.source |
| T1059.007 JavaScript | web.page-new-script-domain.host |
| T1078 Valid Accounts | auth.new-host.account, auth.new-source.account, auth.off-hours.account, auth.success-after-failures |
| T1098 Account Manipulation | account.privileged-group-add, web.cms-admin-created.host |
| T1105 Ingress Tool Transfer | agent.malware.detected |
| T1110 Brute Force | auth.failures-spike.host, auth.failures.source, auth.success-after-failures, web.admin-login.source |
| T1110.001 Password Guessing | auth.failures.account, auth.failures.source |
| T1110.003 Password Spraying | auth.many-accounts.source |
| T1110.004 Credential Stuffing | auth.many-accounts.source |
| T1136 Create Account | web.cms-admin-created.host |
| T1189 Drive-by Compromise | web.page-new-script-domain.host |
| T1190 Exploit Public-Facing Application | web.attack-requests.source |
| T1200 Hardware Additions | network.new-device.sensor |
| T1204.002 Malicious File | agent.malware.detected |
| T1485 Data Destruction | file.mass-change.host |
| T1486 Data Encrypted for Impact | file.mass-change.host |
| T1499 Endpoint Denial of Service | web.server-errors-spike.host, web.site-down.host |
| T1505 Server Software Component | web.cms-extension-installed.host |
| T1543 Create or Modify System Process | agent.fim.changed, network.new-service.host |
| T1557 Adversary-in-the-Middle | web.certificate.host |
| T1565.001 Stored Data Manipulation | agent.fim.changed |
| T1571 Non-Standard Port | network.new-outbound-port.source |
| T1595.002 Vulnerability Scanning | web.scanner.source |
| T1595.003 Wordlist Scanning | web.scanner.source |
| T1685.001 Disable or Modify Windows Event Log | audit.trail-cleared |
| T1685.002 Disable or Modify Cloud Log | audit.trail-cleared |
| T1685.005 Clear Windows Event Logs | audit.trail-cleared |

## Red : 16 techniques réalisées par un moteur, 26 manques déclarés

| ATT&CK | Technique GHOST | Niveau | Moteur |
|---|---|---|---|
| T1046 | database-exposure-inventory | L2 | dbaudit |
| T1595 | detection-coverage-replay | L3 | detectcheck |
| T1590 | dns-records-review | L1 | passive |
| T1595 | exposed-resource-check | L3 | active |
| T1082 | host-inventory | L1 | hostaudit |
| T1049 | host-inventory | L1 | hostaudit |
| T1518 | host-inventory | L1 | hostaudit |
| T1592 | http-headers-review | L1 | passive |
| T1078 | identity-escalation-paths | L2 | idgraph |
| T1087.002 | ldap-exposure-inventory | L2 | ldapaudit |
| T1046 | network-device-mapping | L2 | netmap |
| T1018 | network-device-mapping | L2 | netmap |
| T1046 | network-service-discovery | L2 | discovery |
| T1046 | service-version-fingerprinting | L2 | fingerprint |
| T1557.001 | smb-protocol-inventory | L2 | smbaudit |
| T1078.001 | snmp-default-community-check | L3 | snmpaudit |
| T1596.003 | certificate-transparency-review | L1 | *manque* |
| T1526 | cloud-iam-review | L2 | *manque* |
| T1685.002 | cloud-logging-coverage-review | L2 | *manque* |
| T1580 | cloud-network-exposure-review | L2 | *manque* |
| T1552 | cloud-secrets-exposure-review | L2 | *manque* |
| T1530 | cloud-storage-exposure | L2 | *manque* |
| T1613 | container-k8s-review | L3 | *manque* |
| T1046 | database-exposure-check | L2 | *manque* |
| T1078.001 | default-credentials-check | L3 | *manque* |
| T1590.002 | dns-zone-transfer-check | L3 | *manque* |
| T1558.003 | kerberoasting | L4 | *manque* |
| T1021 | lateral-movement | L5 | *manque* |
| T1087.002 | ldap-ad-enumeration | L3 | *manque* |
| T1111 | mfa-coverage-review | L2 | *manque* |
| T1046 | network-segmentation-validation | L3 | *manque* |
| T1110.003 | password-spraying | L3 | *manque* |
| T1592.002 | patch-level-assessment | L2 | *manque* |
| T1068 | privilege-escalation-validation | L5 | *manque* |
| T1133 | remote-access-exposure-review | L2 | *manque* |
| T1190 | server-side-request-forgery | L4 | *manque* |
| T1135 | smb-share-enumeration | L3 | *manque* |
| T1046 | smtp-relay-check | L3 | *manque* |
| T1602.001 | snmp-exposure-review | L3 | *manque* |
| T1190 | sql-injection | L3 | *manque* |
| T1078 | stale-privileged-account-review | L2 | *manque* |
| T1046 | udp-service-discovery | L2 | *manque* |

## Limites

- A technique listed here has at least one GHOST detection rule (Blue) or engine (Red) mapped to it; it says nothing about how well it is detected or tested in a given environment.
- Blue: a rule only fires on the telemetry the client actually sends; without the source, the technique is not covered there (see the source health, A4).
- Measured detection quality (precision, recall, latency) is published separately, per rule and version (B16).
- This is not a protection score and must not be presented as one.
