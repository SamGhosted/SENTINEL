# Besoins externes

Ce dont le projet aura besoin en dehors du code, et à quel moment. Conformément à la décision [D9](DECISIONS.md#d9--développement-dabord-en-local-et-sur-github), le développement se fait d'abord en local et sur GitHub : la plupart de ces besoins sont repoussés à la fin.

## Maintenant

| Besoin | Usage | Statut |
|---|---|---|
| Dépôt GitHub | code, documentation, revues | en place (privé) |
| Machine locale du porteur de projet | exécution et validation en local | disponible |
| Clés API gratuites pour gods-eye-view (Cesium ion, etc.) | vue avancée d'EYE | à récupérer par le porteur de projet, à stocker dans `.env` (jamais dans Git, D12) |

## Pendant le développement

| Besoin | Usage | Remarque |
|---|---|---|
| Au moins un téléphone réel (Android de préférence) | premiers essais de la couche radio du maillé | le simulateur couvre le reste (D10) |
| Coffre logiciel SoftHSM | protection des clés de signature en développement | gratuit, remplace le coffre matériel (D11) |
| Compilation iOS en ligne (par exemple machines macOS de GitHub Actions) | compiler l'app iOS sans Mac | utile seulement quand l'interface iOS démarrera |

## En fin de projet

### Matériel

| Besoin | Usage | Ordre de prix indicatif |
|---|---|---|
| 4–5 téléphones Android (marques et âges différents, dont un modèle ancien bas de gamme) | mesures réelles du maillé, tests de légèreté | variable, occasion possible |
| 2 iPhone | échanges Android ↔ iPhone, arrière-plan iOS | variable, occasion possible |
| Cartes LoRa compatibles Meshtastic | option longue portée | 30–50 € pièce |
| Coffre matériel (par exemple YubiHSM) ou service de clés d'hébergeur | clé racine des alertes, clés de GHOST | quelques centaines d'euros |

### Comptes et services

| Besoin | Usage | Coût indicatif |
|---|---|---|
| Compte Apple Developer | publication iOS | 99 $/an |
| Compte Google Play | publication Android | 25 $, une fois |
| Hébergeur, nom de domaine, CDN | services SENTINEL, distribution des paquets pays | selon trafic |

### Expertises

| Besoin | Usage | Quand |
|---|---|---|
| Cabinet d'audit cryptographique | audit de la messagerie, du maillé et des alertes signées | **obligatoire** avant ouverture au public (D13) ; plusieurs dizaines de milliers d'euros, à prévoir au budget |
| Professionnels de santé | validation des contenus de premiers secours | **obligatoire** avant ouverture au public (D13) |
| Juriste | RGPD, mineurs, réglementation pays par pays, modèle de mandat GHOST | avant le pilote et avant GHOST L3 |
| Testeurs terrain | pilote (phase 3) | phase 3 |
| Lab de test GHOST (machines volontairement vulnérables, Active Directory de test) | tester GHOST uniquement sur nos propres systèmes | avant les moteurs L2 et plus |
| Qualification PASSI (ANSSI) | vendre de l'audit en France | démarche de plusieurs mois, après GHOST initial |
