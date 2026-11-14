# Mise à jour automatique des vulnérabilités (`ghostd cve update`)

GHOST doit être **tenu au courant en continu** des nouvelles vulnérabilités
connues. Décision [D40](../DECISIONS.md) : le **moteur de corrélation reste hors
ligne** (il lit un fichier `ghost.cvedata.v1` local, sans réseau), et un
composant **séparé et autorisé au réseau** rafraîchit ce fichier hors bande.
`ghostd cve update` est ce composant.

## Ce qu'il fait

1. interroge une **base internationale** — **OSV** (`api.osv.dev`), flux ouvert
   qui agrège de nombreuses sources (NVD, GitHub, distributions Linux…) ;
2. **normalise** les réponses au format `ghost.cvedata.v1` ;
3. **valide** le résultat exactement comme le moteur le lira (champs inconnus
   refusés) ;
4. écrit le fichier **seulement** si la mise à jour a réussi. Un échec, ou aucune
   vulnérabilité trouvée, **laisse l'ancien fichier en place** (pas de régression
   silencieuse).

Le moteur `vuln` n'est jamais touché : aucune connexion réseau n'entre dans le
chemin d'évaluation. Une évaluation reste reproductible et hors ligne.

## Utilisation

```sh
# par paquets explicites (ECOSYSTEME:NOM ; l'écosystème peut porter une version)
ghostd cve update -out cvedata.json -packages "PyPI:django,npm:lodash,Debian:12:openssl"

# à partir d'un audit d'hôte (les paquets dpkg/apk/rpm de la machine)
ghostd host-audit -i-own-this-machine -operator "Sam" -format findings >/dev/null
ghostd host-audit -i-own-this-machine -operator "Sam" -format json | ghostd cve update -out cvedata.json -from -

# puis la corrélation reste hors ligne :
ghostd netmap ... -format findings > carte.findings.json   # ou un host-audit
ghostd vuln -data cvedata.json -in carte.findings.json
```

Écosystèmes OSV : les langages fonctionnent directement (`PyPI`, `npm`, `Go`,
`crates.io`, `Maven`…). Les **paquets système** sont versionnés par OSV
(`Debian:12`, `Ubuntu:20.04:LTS`, `Alpine:v3.18`) : interroger la release exacte
évite d'inclure des avis d'autres versions de la distribution.

L'option `-from` (audit d'hôte) **déduit la release depuis la section `host`**
du rapport (`distribution` = `ID`, `version` = `VERSION_ID` de
`/etc/os-release`) :

| Distribution (ID) | Gestionnaire | Écosystème OSV produit |
| --- | --- | --- |
| `debian` | dpkg | `Debian:<n>` (ex. `Debian:12`) |
| `alpine` | apk | `Alpine:v<majeur.mineur>` (ex. `Alpine:v3.19`) |
| `rocky` | rpm | `Rocky Linux:<n>` (ex. `Rocky Linux:9`) |
| `almalinux` | rpm | `AlmaLinux:<n>` (ex. `AlmaLinux:9`) |
| `ubuntu` | dpkg | `Ubuntu` (non versionné — voir ci-dessous) |

Le découpage suit la table des écosystèmes du schéma OSV (`ossf/osv-schema`).
Trois garde-fous **« fail closed »** : la release n'est appliquée qu'au
gestionnaire natif de la distribution (un paquet `snap`/`pip` embarqué garde
son écosystème propre, jamais `Debian:12`) ; une `VERSION_ID` absente ou
malformée retombe sur l'écosystème non versionné (`dpkg→Debian`, `apk→Alpine`,
`rpm→Red Hat`) plutôt que d'inventer une release ; une distribution inconnue
retombe de même. **Ubuntu** reste non versionné (son nom OSV porte un suffixe
`:LTS` obligatoire que `VERSION_ID` seul ne confirme pas), mais n'est plus
confondu avec `Debian`. **Red Hat** reste non versionné (OSV le découpe par CPE,
pas par numéro de release). Pour cibler une release non couverte, passe-la
explicitement avec `-packages` (ex. `-packages "Ubuntu:22.04:LTS:openssl"`).

## Automatiser : deux fois par semaine

Les hôtes à autoriser dans le pare-feu / la politique réseau de l'instance :
**`api.osv.dev`** (HTTPS). `cve update` refuse toute URL non `https`.

### systemd (recommandé)

`/etc/systemd/system/ghost-cve.service` :
```ini
[Unit]
Description=GHOST — mise à jour des vulnérabilités (OSV)
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
# adapte l'utilisateur, les chemins et la liste de paquets de ton parc
ExecStart=/usr/local/bin/ghostd cve update -out /var/lib/ghost/cvedata.json -packages "Debian:12:openssl,PyPI:django"
User=ghost
```

`/etc/systemd/system/ghost-cve.timer` (lundi et jeudi à 4 h, avec rattrapage) :
```ini
[Unit]
Description=GHOST — rafraîchir les vulnérabilités deux fois par semaine

[Timer]
OnCalendar=Mon,Thu 04:00
Persistent=true

[Install]
WantedBy=timers.target
```
```sh
sudo systemctl enable --now ghost-cve.timer
```

### cron (équivalent)
```cron
0 4 * * 1,4  ghost  /usr/local/bin/ghostd cve update -out /var/lib/ghost/cvedata.json -packages "Debian:12:openssl,PyPI:django"
```

## Limites honnêtes

- Un **match reste « probable »**, jamais « confirmé » : une bannière/version est
  ce que le service annonce, et une distribution corrige souvent une faiblesse
  sans changer le numéro amont.
- Le score **CVSS vaut 0** quand OSV ne fournit pas de vecteur CVSS v3 (vieilles
  CVE, notamment) : absence de score, pas score nul de gravité.
- **NVD** en direct demande une clé d'API (secret) : extension prévue, à ajouter
  via la gestion de secrets de l'instance, pas en clair.
- Le fichier est daté à chaque écriture ; affiche toujours sa date d'actualité.
