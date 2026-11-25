# Laboratoire de test de GHOST

Objectif : mesurer honnêtement ce que GHOST **trouve**, **explique** et **corrige** (Red), et ce qu'il **voit** et **bloque** pendant une intrusion simulée (Blue), afin de l'améliorer. Toutes les machines vulnérables citées sont des projets **publics, conçus pour l'entraînement** ; on ne les installe que dans un réseau isolé.

## 0. Règles de sécurité du laboratoire (à respecter strictement)

1. **Réseau isolé** : un réseau virtuel « hôte seulement » (*host-only*) dédié, sans passerelle ni NAT. Les machines vulnérables ne doivent **jamais** être reliées à Internet ni au réseau de ta box : elles seraient compromises en quelques minutes.
2. **Internet seulement pendant l'installation**, puis débranché (instantané de chaque VM juste après).
3. **Instantanés** (*snapshots*) avant chaque série de tests : on revient à l'état initial entre deux essais.
4. Aucun vrai mot de passe, aucune vraie donnée dans le laboratoire.
5. Le laboratoire tourne sur ta machine ou un serveur à toi : c'est ton propre réseau, ce qui autorise `ghostd assess`.

## 1. Plan réseau

Réseau isolé : `10.66.0.0/24` (privé). Hyperviseur au choix : VirtualBox, VMware Workstation, Proxmox.

| Nom | Adresse | Système | Rôle | Ressources |
|---|---|---|---|---|
| `ghost` | 10.66.0.10 | Debian 12 ou Ubuntu 24.04 | GHOST (Red + Blue), rsyslog récepteur | 2 vCPU, 4 Go, 40 Go |
| `web` | 10.66.0.20 | Ubuntu 24.04 + Docker | Nginx devant OWASP Juice Shop et DVWA ; `ghost-enforce` | 2 vCPU, 4 Go |
| `msf2` | 10.66.0.30 | Metasploitable 2 | services anciens et vulnérables | 1 vCPU, 1 Go |
| `lnx` | 10.66.0.40 | Ubuntu 24.04 | serveur Linux **mal configuré** volontairement | 1 vCPU, 2 Go |
| `dc` | 10.66.0.50 | Windows Server 2022 (évaluation 180 jours) | contrôleur de domaine `lab.local` mal configuré | 2 vCPU, 4 Go |
| `pc` | 10.66.0.60 | Windows 11 (évaluation) | poste du domaine | 2 vCPU, 4 Go |
| `kali` | 10.66.0.99 | Kali Linux | poste du testeur (scénarios Blue, outils ZAP, Nuclei, Trivy) | 2 vCPU, 4 Go |

Version allégée (machine modeste) : `ghost`, `web`, `msf2`, `lnx`, `kali` (sans Windows) ; ajouter `dc` et `pc` ensuite.

Option avancée pour Active Directory : **GOAD** (*Game Of Active Directory*, Orange Cyberdefense, projet public), qui monte une forêt AD volontairement vulnérable ; plus réaliste mais lourd (plusieurs VM).

## 2. Les machines et les faiblesses à placer

### `msf2` — Metasploitable 2 (Rapid7, image publique)
Rien à configurer : elle contient d'origine des dizaines de services anciens (FTP, Telnet, SSH ancien, SMB/Samba, MySQL et PostgreSQL faibles, Apache ancien, etc.). Sert à tester la **découverte**, l'**identification des versions**, le **rapprochement CVE** et les moteurs **SMB**, **bases de données**, **SNMP**.

### `web` — Nginx + OWASP Juice Shop + DVWA
- Juice Shop (`bkimminich/juice-shop`) et DVWA (`vulnerables/web-dvwa`) en conteneurs Docker, publiés derrière Nginx.
- Faiblesses de configuration à placer dans Nginx (pour les contrôles web de GHOST) :
  - `ssl_protocols TLSv1 TLSv1.1 TLSv1.2;` (TLS anciens acceptés) et un certificat auto-signé **expirant dans 10 jours** ;
  - aucun en-tête de sécurité (pas de HSTS, CSP, X-Content-Type-Options) ;
  - `server_tokens on;` (version annoncée) ;
  - un port 80 servant le site **sans redirection** vers HTTPS ;
  - un répertoire `/.git/` et un `/admin/` accessibles (fichiers factices).
- Journal d'accès Nginx au format par défaut (*combined*), transmis à `ghost` (voir §4).

### `lnx` — Ubuntu mal configurée (pour l'audit de configuration)
Réglages à appliquer volontairement (chacun correspond à un contrôle de `ghostd confaudit`) :

| Réglage | Contrôle GHOST attendu |
|---|---|
| `PermitRootLogin yes`, `PasswordAuthentication yes`, `PermitEmptyPasswords yes` | LNX-SSH-ROOT, LNX-SSH-PASSWORD, LNX-SSH-EMPTY |
| un utilisateur avec `NOPASSWD: ALL` dans sudoers | LNX-SUDO-NOPASSWD |
| un second compte UID 0 | LNX-UID0 |
| `PASS_MAX_DAYS 99999` | LNX-PASS-MAXDAYS |
| pare-feu désactivé, auditd non installé | LNX-FIREWALL, LNX-AUDITD |
| `net.ipv4.ip_forward=1`, `accept_redirects=1`, `kernel.randomize_va_space=0` | LNX-IP-FORWARD, LNX-REDIRECTS, LNX-ASLR |
| un fichier inscriptible par tous dans `/etc` | LNX-WORLD-WRITABLE |
| service `telnetd` actif | LNX-INSECURE-SERVICES |
| mises à jour non appliquées | LNX-UPDATES |

Envoi des journaux système (`auth`, `sudo`) vers `ghost` (voir §4).

### `dc` — contrôleur de domaine `lab.local` mal configuré
| Réglage | Contrôle GHOST attendu |
|---|---|
| longueur minimale des mots de passe 7, aucun verrouillage | AD-PASSWORD-LENGTH, AD-LOCKOUT |
| 7 membres dans « Domain Admins » | AD-DOMAIN-ADMINS |
| un compte administrateur avec un SPN | AD-KERBEROASTABLE |
| un compte sans pré-authentification Kerberos | AD-ASREP |
| un ordinateur en délégation non contrainte | AD-UNCONSTRAINED-DELEGATION |
| LAPS non déployé | AD-LAPS |
| signature LDAP non exigée, `LmCompatibilityLevel` à 2, SMBv1 activé | AD-LDAP-SIGNING, AD-NTLMV1, AD-SMB1 |
| stratégie d'audit vide | AD-AUDIT-POLICY |

Journaux Windows (sécurité) transmis à `ghost` (voir §4).

### `pc` — poste Windows 11
Pare-feu du profil Public désactivé, BitLocker absent, journalisation PowerShell absente, 4 administrateurs locaux → WIN-FIREWALL, WIN-BITLOCKER, WIN-POWERSHELL-LOGGING, WIN-LOCAL-ADMINS.

## 3. Installer GHOST sur `ghost`

```
git clone … SENTINEL && cd SENTINEL
sudo sh scripts/install-ghost-labo.sh          # construit et installe tous les programmes GHOST
ghostd selfcheck -data /var/lib/ghost
```

### 3.1 Bases à préparer **pendant** que `ghost` a encore Internet

```
ghost-pkgvuln update -ecosystem "Ubuntu:24.04:LTS" -out /var/lib/ghost/console/pkgdb   # lnx, web, kali
ghost-pkgvuln update -ecosystem "Debian:12" -out /var/lib/ghost/console/pkgdb          # si une VM Debian
# (ghostd cve update ne télécharge pas de base complète : il interroge OSV pour une liste de paquets, voir MISE-A-JOUR-CVE.md)
```

### 3.2 La console unifiée (point d'entrée unique)

```
ghost-console init  -workspace /var/lib/ghost/console -org "Labo" -admin sam
#   → mot de passe affiché une fois + lien otpauth:// à ajouter dans une application TOTP (Aegis, FreeOTP…)
ghostd serve -data /var/lib/ghost &                                   # démon : mandats, moteurs, Blue Team
ghost-console serve -workspace /var/lib/ghost/console -org "Labo" \
    -addr 10.66.0.10:8770 -agents-addr 10.66.0.10:8771 -ghostd-sock /var/lib/ghost/ghostd.sock
```

Depuis `kali` (ou l'hôte) : `https://10.66.0.10:8770` (certificat auto-signé créé dans `keys/console.crt` ; l'accepter pour le laboratoire). Toutes les vues — Commandement, SOC, NOC, SIEM, Apicu, Audit, Vulnérabilités, Conformité, NIS2, Gouvernance, Rapports, Journal — lisent le même espace de travail.

Points d'attention :
- **le mandat `m-labo` doit être signé et publié** (`ghostd mandate …`, voir `GHOSTD.md`) : sans lui, chaque lot de journaux est refusé ;
- sans `local_users` dans `world.json`, GHOST **refuse les niveaux L4 et L5** : configurer les **approbations signées** (`DEPLOIEMENT.md` §5) avant le scénario B5 ;
- la console n'accepte que des connexions avec mot de passe **et** code TOTP ; 5 échecs verrouillent le compte 15 minutes.

### 3.3 Apicu devant le site `web`

1. Console → **Apicu** → *Nouvel agent* `web-lab`, chiffrement **HTTP seulement (laboratoire)** (ou HTTPS si l'agent reçoit un certificat). Le jeton de l'agent est affiché **une seule fois**.
2. Sur `web` : Nginx écoute en `127.0.0.1:8080` ; Apicu prend le port 80 devant lui :
   ```
   /etc/ghost-apicu/agent.json
   {"agent":"web-lab","saas":"https://10.66.0.10:8771","saas_ca":"/etc/ghost-apicu/console.crt",
    "token_file":"/etc/ghost-apicu/agent.token","trusted_keys":"/etc/ghost-apicu/apicu.pub.pem",
    "state_dir":"/var/lib/ghost-apicu","upstream":"http://127.0.0.1:8080","listen_http":"0.0.0.0:80","sync_seconds":10}
   ```
   copier depuis `ghost` : `keys/console.crt` et `keys/apicu.pub.pem` de l'espace de travail ; puis `ghost-apicu -config /etc/ghost-apicu/agent.json`.
3. Pour tester d'abord sans rien bloquer : passer les couches en **APPRENDRE** dans la console, observer le SOC, puis passer en **BLOQUER** couche par couche.
4. Pour les couches réseau du noyau (ports, sorties) : `"host_firewall": true` dans `agent.json` (droit `CAP_NET_ADMIN`) ; une règle qui coupe l'agent de la console est **annulée seule au bout de 2 minutes**.

## 4. Faire arriver les journaux (Blue)

Sur `ghost`, deux entrées :
- **syslog direct** pour les journaux système Linux : `GHOST_BLUE_SYSLOG_SOURCE=lab-syslog`, `GHOST_BLUE_SYSLOG_LISTEN=10.66.0.10:5514`, `GHOST_BLUE_SYSLOG_ALLOW=10.66.0.0/24` ;
- **fichiers suivis** pour le web et Windows, écrits par rsyslog qui reçoit sur le port 514 et range chaque source dans son fichier :
  `GHOST_BLUE_FILES=source=lab-web,format=webaccess,host=web.lab,path=/var/log/lab/web-access.log;source=lab-dc,format=windows,path=/var/log/lab/dc.ndjson`

Côté machines :
- `lnx` et `msf2` : `*.* @@10.66.0.10:5514` dans rsyslog (auth et sudo au minimum) ;
- `web` : rsyslog `imfile` sur `/var/log/nginx/access.log`, envoyé à `ghost:514` et réécrit tel quel dans `/var/log/lab/web-access.log` ;
- `dc` et `pc` : NXLog CE ou Winlogbeat, journal **Security**, en JSON une ligne par évènement, vers `ghost:514`, réécrit dans `/var/log/lab/dc.ndjson`.

**C'est aussi un point de test** : noter tout ce qui a été difficile à raccorder, c'est un manque à corriger dans GHOST.

Blocage : installer `ghost-enforce` sur `web` avec `GHOST_ENFORCE_BACKEND=nginx`, une liste de refus incluse dans Nginx, et `GHOST_ENFORCE_PROTECTED=10.66.0.10` (ne jamais bloquer GHOST). Réponse configurée en mode `propose` (voir `BLUE-REPONSE.md` et `BLUE-WAF.md`).

## 5. Volet Red : ce qu'on lance et ce qu'on attend

| Étape | Commande (sur `ghost` sauf indication) | Doit trouver |
|---|---|---|
| R1 Réseau | `ghostd assess -i-own-this-network -operator "Sam" -range 10.66.0.0/24 -data /var/lib/ghost/assess -format markdown -out r1.md` | toutes les machines ; services de `msf2` ; versions anciennes avec CVE (KEV/EPSS) ; TLS anciens et certificat proche de l'expiration sur `web` ; SMB, bases de données et SNMP faibles |
| R2 Configuration et vulnérabilités Linux | sur `lnx` : `sudo sh collect-linux.sh > lnx.json` (ou Ansible : `collectors/fleet/collect-linux.yml` pour toutes les VM Linux) ; puis console → **Audit** → déposer le fichier | les 15 contrôles du tableau `lnx` **et** l'analyse authentifiée des paquets (vue Vulnérabilités) |
| R3 Configuration AD et Windows | sur `dc` : `collect-ad.ps1`, sur `pc` : `collect-windows.ps1` ; puis déposer dans la console (Audit) | les contrôles des tableaux `dc` et `pc` (**premier essai réel des collecteurs PowerShell**) |
| R4 Web en profondeur | sur `kali` : ZAP en mode *baseline* et Nuclei sur `web` ; Trivy sur les images Docker de `web` ; puis `ghost-toolimport` (branche volet 3) | en-têtes absents, `.git` exposé, composants vulnérables de Juice Shop et DVWA |
| R5 Organisation | `ghostd orgaudit -template -org "Labo"`, réponses fictives, déposées dans la console | écarts déclarés ; Conformité NIS2, assurance, ISO 27001 ; PSSI et EBIOS (Gouvernance) |
| R6 Rapport | console → **Rapports** → *Générer le rapport scellé* | rapport complet, scellé Ed25519, téléchargeable |

Pour chaque faiblesse placée, remplir la grille `grille-resultats.csv` : trouvée ou non, gravité donnée, explication claire ou non, correction juste ou non.

## 6. Volet Blue : scénarios d'intrusion simulée

Joués depuis `kali` vers les machines du laboratoire uniquement. Pour chacun, noter l'heure de début, puis l'heure de l'alerte GHOST.

| # | Ce que fait le testeur | Règle GHOST attendue | Réponse attendue |
|---|---|---|---|
| B1 | balayage de ports de `lnx` et `web` | `network.many-ports.source` (si les flux réseau ou journaux du pare-feu arrivent ; sinon **non vu** : à noter) | proposition de blocage de l'adresse de `kali` |
| B2 | essais de mots de passe SSH en série sur `lnx` | `auth.failures.source`, `auth.failures.account`, `auth.failures-spike.host` | blocage proposé |
| B3 | même chose puis connexion réussie | `auth.success-after-failures` | alerte haute, dossier |
| B4 | essais sur de nombreux comptes différents | `auth.many-accounts.source` | blocage proposé |
| B5 | scanner web (ZAP actif, Nikto) contre `web` | `web.scanner.source`, `web.attack-requests.source` | blocage sur Nginx via `ghost-enforce` après approbation |
| B6 | connexions répétées à la page d'administration | `web.admin-login.source` | alerte |
| B7 | ajout d'un compte au groupe « Domain Admins » sur `dc` | `account.privileged-group-add` | alerte haute |
| B8 | effacement du journal de sécurité sur `dc` | `audit.trail-cleared` | alerte haute |
| B9 | connexion d'un compte depuis une machine inhabituelle | `auth.new-source.account`, `auth.new-host.account` | alerte (après période d'apprentissage) |
| B10 | arrêt du serveur web | `web.site-down.host` (sonde de disponibilité) | alerte |
| B11 | arrêt de l'envoi des journaux de `lnx` | alerte « source muette » | alerte d'exploitation |
| B12 | rejeu inoffensif par GHOST lui-même (`detectcheck`) | traces repérées par la détection | mesure de couverture |
| B13 | injections SQL, XSS, traversée, Log4Shell, scanner, `/.env` contre `web` (derrière Apicu) | couches 4 (WAF), 6 (robots), 1 (bannissement) | **bloqué immédiatement**, visible en direct dans SOC et SIEM ; le visiteur légitime reste servi |
| B14 | une même adresse multiplie les tentatives | escalade entre couches | bannissement au niveau réseau |

À mesurer pour chaque scénario : **détecté ?**, **délai**, **gravité**, **explication compréhensible ?**, **blocage proposé, approuvé, appliqué, levé à échéance ?**, **faux positifs** générés pendant l'essai.

Puis : `ghostd blue coverage` (couverture ATT&CK), `ghostd blue tuning` (règles à régler), `ghostd blue report -org labo` (bilan).

## 7. Ce qu'on attend à coup sûr comme manques (à confirmer)

Pour ne pas être surpris, et pour orienter les améliorations :
- B1 n'est vu que si des flux réseau (NetFlow, Zeek) ou des journaux de pare-feu arrivent ;
- les réponses attendent une double approbation : le blocage ne sera pas instantané ;
- les failles de logique de Juice Shop ne seront pas trouvées automatiquement ;
- certaines recommandations des moteurs techniques sont génériques et en anglais ;
- l'envoi des journaux Windows demande un transitaire (NXLog ou Winlogbeat) : à évaluer.

## 8. Après les tests

1. Remplir la grille, l'envoyer avec les rapports produits (`r1.md`, constats JSON, rapport de cabinet, `blue report`).
2. Classer chaque manque : **non détecté**, **mal expliqué**, **mauvaise correction**, **faux positif**, **difficile à installer**.
3. On en tire la liste d'améliorations de GHOST, par ordre d'impact.
4. Rejouer la même campagne après les améliorations, depuis les mêmes instantanés : la comparaison mesure le progrès.
