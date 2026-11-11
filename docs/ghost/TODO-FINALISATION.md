# GHOST — to-do de finalisation

État vivant de ce qu'il reste pour atteindre l'objectif (voir le cap dans
`FEUILLE-DE-ROUTE-RED.md` : deux équipes autonomes qu'une entreprise utilise
réellement). ✅ fait/fusionné · 🔄 en cours · ⬜ à faire.

## A. Capacité red team (autonomie)
- 🔄 **R5 — Collecte identités/cloud** (normalisation hors ligne faite : `COLLECTE-IDENTITES.md`) : lecture Active Directory / Entra ID /
  rôles cloud (alimente le graphe d'identités) + IAM cloud + conteneurs/k8s.
  Première étape sûre : normaliser un inventaire fourni en `idgraph.Export`
  (lecture seule, testé sur fixtures) ; collecteurs en direct ensuite.
- ⬜ **Moteurs de preuve d'impact « vivants »** (R4/R6 vivant) sous le contrat
  `PREUVE-IMPACT.md`, chacun avec revue dédiée.
- ⬜ **Élargir protocoles/services** au-delà de HTTP/bannières (SSH/SMB/LDAP/
  SNMP/DB en lecture d'abord).
- ⬜ **R7 — Pivot/relais** en réseau segmenté (conception + décision de sûreté).
- ⬜ **R9 — Orchestration autonome** : reco → exploitation → élévation → capture,
  dans le périmètre du mandat, fail closed.

## B. Mesure
- ✅ **Banc d'épreuve** (`internal/bench`, `cmd/ghost-bench`) : labo *web-basics*
  à solution connue, **rappel 11/11, précision 11/11**, conforme (vérifié au
  registre). Reste : ⬜ élargir les scénarios (autres domaines/niveaux).
- ⬜ **R8 — Revue par un pentester humain** externe + labo multi-domaines.

## C. Blue team (usage réel)
- ✅ **Connecteurs réels (D2)** : syslog, journaux Windows/EDR, journaux cloud,
  hors ligne, bornés et robustes aux entrées hostiles (`internal/blue/connect`).
- ⬜ **Réglage de la détection** (maîtrise des faux positifs) + validation.

## D. Interface
- ✅ **Console web locale, lecture seule** (`ghostd web`, loopback uniquement,
  pages intégrées, thème sombre/clair). ⬜ Reste : actions depuis le web (par le
  chemin gardé), authentification si exposition autre que locale.

## E. Finitions « de bout en bout »
- ✅ `ghostd report` + `ghostd coverage`.
- ⬜ **Export de rapport signé** (livrable scellé).
- ⬜ Exposer **idgraph** et **attackpath** via `ghostd`.

## F. Qualité / durcissement avant release
- ⬜ **govulncheck en CI** + fuzz étendu (webcheck, attackpath, catalog, report).
- ⬜ **Revue de sécurité globale finale** (skill `security-audit`).

## G. Hors code — prérequis bloquants (porteur de projet)
- ⬜ **Audit cryptographique externe** indépendant.
- ⬜ **Clés FIDO2 / HSM** (le logiciel A2 est prêt à les recevoir).
- ⬜ **Validation juridique** du mandat-type, par pays.
- ⬜ **Qualification PASSI (ANSSI)** / exigences **SecNumCloud** pour l'hébergement.

---
Priorité immédiate : B (mesurer), puis A (R5, moteurs vivants) et C (connecteurs
blue) — ce qui rend GHOST réellement utilisable par une entreprise.
