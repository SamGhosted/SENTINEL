# Corrélation CVE hors ligne (`ghostd vuln`)

Donne du sens aux constats de la couche « connaissance du terrain » : à partir
d'un produit et d'une version (bannière d'un service cartographié par `netmap`,
ou paquet listé par `host-audit`) et d'un **jeu de données CVE fourni hors
ligne**, GHOST rapproche les faiblesses connues et annote des constats §13
(identifiant CVE dans le titre, score CVSS). Code : `ghost/internal/vuln`.

```sh
ghostd vuln -data CVEDATA.json -in NETMAP.json|HOSTAUDIT.json|- [-format text|json|findings] [-out FICHIER]
```

## Garanties

- **Aucun accès réseau, aucun téléchargement** : le jeu de données est une
  entrée (fichier), jamais récupéré par GHOST.
- Entrée **validée** : champs inconnus refusés, identifiants `CVE-AAAA-NNNN…`,
  score 0–10, versions bornées, au plus 50 000 entrées ; le moindre doute refuse
  tout le fichier.
- **Déterministe et borné** (au plus 10 000 correspondances ; sinon le résultat
  est marqué incomplet). Pas d'horloge : la date est celle de la preuve source.
- Une correspondance est **probable**, jamais confirmée : une bannière est ce que
  le service prétend, et les distributions corrigent souvent sans changer la
  version amont.

## Format du jeu de données (`ghost.cvedata.v1`)

```json
{"format":"ghost.cvedata.v1","entries":[
  {"id":"CVE-2023-38408","product":"openssh","cvss":9.8,"affected":[{"from":"5.5","before":"9.3"}]},
  {"id":"CVE-2020-0001","product":"foo","cvss":2.0,"exact":["1.0"]}
]}
```

`before` est exclusif. Les versions sont comparées par suites de nombres
(`9.6p1` → 9.6.1). Le produit est en minuscules (`openssh`, `nginx`…) ; pour
les paquets, l'époque (`1:`) et la révision de la distribution sont ignorées.

## Constats

Règle `VULN-CVE-MATCH`, confiance *probable*, gravité selon le score : ≥ 7 high,
≥ 4 medium, sinon low. Identité d'un constat : cible + CVE.

## Priorisation : exploitation connue (KEV) et probabilité (EPSS)

*Ajout de novembre 2026 (§4.5 du rapport, D53). Paquet `internal/vulnprio`.*

```sh
./ghostd vuln -data cve.json -in netmap.json -format priorities \
  -kev known_exploited_vulnerabilities.json -epss epss_scores-current.csv.gz \
  -critical dc1.acme.example,erp.acme.example -low lab.acme.example
```

`-format priorities-json` donne le même résultat en JSON (`ghost.vulnprio.v1`).

**Sources, fournies hors ligne par l'administrateur.** GHOST ne télécharge rien ici.
- **KEV** : le catalogue de la CISA des vulnérabilités exploitées (JSON). Il est publié sur le site de la CISA ; vérifiez-en l'adresse sur cisa.gov.
- **EPSS** : les scores de FIRST, c'est-à-dire la probabilité d'exploitation dans les 30 jours (CSV, compressé ou non). Le fichier du jour est référencé depuis first.org/epss.

Seuls les identifiants, dates, indicateurs et scores sont lus et validés. Le texte libre des flux (descriptions, actions demandées) est ignoré : une donnée importée n'est **jamais une instruction**.

**Trois états distincts** :

| État | Sens |
|---|---|
| publiée | présente dans le jeu de données CVE (non listée si rien ne correspond) |
| `relevant` | correspond à un produit et une version de l'inventaire ; probable, car une bannière ou une liste de paquets est ce que le logiciel annonce |
| `exploited_in_the_wild` | de plus listée par KEV : exploitée **quelque part dans le monde**. Ce n'est **pas** une exploitation confirmée sur l'actif du client : seule une investigation l'établit |

**Priorités**, de P1 à P4 :

| Priorité | Condition |
|---|---|
| P1 | listée par KEV, et exposée au réseau, ou sur un actif critique, ou utilisée par des rançongiciels |
| P2 | listée par KEV ; ou probable (EPSS ≥ 10 % ou centile ≥ 95) sur un actif exposé ou critique ; ou score ≥ 9 sur un actif exposé ou critique |
| P3 | probable (EPSS) ; ou score ≥ 7 |
| P4 | le reste |

Un actif « exposé » est vu depuis le réseau (`netmap`), et pas seulement installé (`host-audit`). Sur un actif déclaré de faible criticalité (`-low`), la priorité baisse d'un cran, sauf P1. Les éléments sont triés par priorité, puis par EPSS, puis par score. Chaque élément donne ses raisons et une recommandation (correctif de l'éditeur, échéance CISA si listée, puis re-test).

**Fraîcheur.** Chaque source porte sa date. Au-delà de 14 jours pour KEV et de 7 jours pour EPSS, ou quand une source manque, le résultat le dit (`freshness.stale`, notes en clair) et la confiance de chaque élément passe à `low`. Une faiblesse absente d'un catalogue KEV ancien est « inconnue », pas « non exploitée ».

**Limite.** Une priorité est une **recommandation** pour un humain. Rien n'est déclenché à partir d'elle, et un indicateur isolé ne suffit jamais à une action.
