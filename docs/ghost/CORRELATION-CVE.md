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
