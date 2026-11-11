# GHOST — essayer en local ce qui fonctionne déjà

Guide rapide pour voir tourner, sur ta machine, ce qui est construit aujourd'hui.
Prérequis : **Go 1.26+** et le dépôt cloné. Tout se passe dans `ghost/`.

## 1. Vérifier que tout compile et que les tests passent
```
cd ghost
make check      # go vet ./... + go test ./...   (équivaut à: go test ./...)
```
C'est la preuve la plus directe que le noyau, les 7 moteurs, le blue team et
l'analyseur d'identités fonctionnent comme prévu (chaque composant a ses tests,
y compris des tests de bout en bout).

## 2. Construire les binaires
```
make build      # produit bin/ghostd et bin/ghost-verify (statiques, CGO off)
```

## 3. Voir le chemin gardé de bout en bout (le plus parlant)
```
./bin/ghostd demo
```
Le mode démo fait passer quelques demandes dans **tout** le chemin (point de
décision → jeton → egress → registre) et affiche, pour chacune, `executed` ou
`denied` avec le motif ; puis il **vérifie le registre**. Exemple de sortie :
```
req-allow-scan     executed   [allow: every rule is satisfied]
req-deny-scope     denied     [target_out_of_scope: ...]
req-deny-level     denied     [level_exceeds_mandate: ... l3_campaign_unframed: ...]
ledger valid: 19 entries, 1 checkpoint(s)
```
Ça écrit un répertoire de données `./.ghost-dev/` (clé, registre). Ensuite tu
peux **revérifier le registre indépendamment** :
```
./bin/ghost-verify -key .ghost-dev/ledger-pub.pem .ghost-dev/ledger
```
(`./bin/ghostd demo -ephemeral-key` fait la même démo sans rien écrire sur
disque — pratique pour un essai jetable.)

## 4. Piloter le démon
Dans un terminal :
```
./bin/ghostd serve -data ./.ghost-dev
```
Dans un autre :
```
./bin/ghostd engines     # liste les moteurs et leurs techniques
./bin/ghostd modules     # modules red/blue actifs
./bin/ghostd help        # toutes les sous-commandes
```
Pour aller plus loin (publier un mandat signé, soumettre une demande réelle,
approuver, poser le coupe-circuit) : suis `docs/ghost/GHOSTD.md`, et pour une
configuration d'instance complète `docs/ghost/DEPLOIEMENT.md` avec l'exemple
`ghost/deploy/world.example.json`.

## 5. Exécuter un moteur « pour de vrai » (optionnel, avancé)
Les tests de bout en bout des moteurs actifs se lient à une adresse TEST-NET
(192.0.2.x) et sont **ignorés** si elle n'est pas liable. Sur une machine Linux
où tu peux l'ajouter à l'interface loopback, ils s'exécutent réellement :
```
go test ./internal/engines/...        # ignorés si TEST-NET non liable
```
En intégration continue (ou avec ces adresses présentes), ils tournent vraiment
et prouvent le comportement réseau de bout en bout.

## Rapport et couverture (hors ligne)
```
./bin/ghostd coverage                       # carte de couverture méthodologique (texte)
./bin/ghostd coverage -format json
./bin/ghostd findings export -in REQ.json -as alice -format json > findings.json
./bin/ghostd report -in findings.json -format markdown -title "Audit ACME" -scope "app.acme"
```
`report` produit le livrable (synthèse, findings, score CVSS, remédiation, carte
de couverture) en Markdown ou JSON ; `coverage` montre ce que les moteurs
couvrent aujourd'hui, par domaine.

## Console web locale (lecture seule)
```
./bin/ghostd serve &                                   # le démon
./bin/ghostd web                                       # http://127.0.0.1:8765
./bin/ghostd web -addr 127.0.0.1:9000 -as alice -report findings.json
```
La console (thème sombre, thème clair au bouton) affiche mandats, moteurs,
modules, carte de couverture, état et alertes récentes de la partie blue, et un
rapport déjà généré (`-report`, l'export JSON de `findings export`). Le registre
se vérifie à la demande (bouton « Verify ledger »). **Lecture seule** : aucune
action (submit, approbation, arrêt d'urgence) n'est possible depuis le web ; elles
restent sur le chemin gardé en CLI. Le serveur refuse toute adresse non locale,
rejette les en-têtes `Host` étrangers et envoie une politique CSP stricte. `-as`
est l'identité déclarée pour les opérations blue qui en demandent une (par défaut
`console`) ; si la politique la refuse, le panneau affiche le refus.

## Ce qui n'existe pas encore
- La **collecte réelle** d'identités/cloud et les moteurs d'exploitation vivants
  (feuille de route `docs/ghost/FEUILLE-DE-ROUTE-RED.md`).
- Les **actions** depuis la console web (elle est en lecture seule dans cette version).
