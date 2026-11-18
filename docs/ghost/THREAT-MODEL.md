# GHOST — modèle de menace

*Rapport de novembre 2026, §11 et §12 ; approfondit [ARCHITECTURE.md](ARCHITECTURE.md) §10. Voir aussi [ISOLATION.md](ISOLATION.md) et [AUDIT-NOYAU-V0.md](AUDIT-NOYAU-V0.md).*

## 1. Ce qu'on protège

| Actif | Pourquoi |
|---|---|
| le **pouvoir d'agir** sur les systèmes des clients (moteurs, réponses L5) | le détourner, c'est obtenir un outil pointé sur leurs infrastructures |
| le **registre d'audit** | c'est la preuve de ce que GHOST a fait ou refusé |
| les **données des clients** (évènements, dossiers, pièces, constats) | confidentialité, secret des affaires, données personnelles |
| les **clés** : signature du registre, signataires des mandats, approbateurs, jetons d'exécution | elles fondent l'autorisation |
| la **visibilité** : capteurs, détection | un défenseur aveugle sans le savoir est pire qu'un défenseur averti |

## 2. Frontières de confiance

```
 postes et équipements du client ──(syslog TLS mutuel, API, fichiers)──▶ collecteur ──▶ détection ──▶ réponse ──▶ point de décision ──▶ orchestrateur ──▶ contrôleur de sortie ──▶ systèmes du client
        non fiables                                                       │                                   │
                                                                         registre d'audit ◀────────────── tout est journalisé avant d'agir
 opérateurs, approbateurs, signataires ──(socket locale, signatures)──▶ interface de contrôle
 flux de renseignement (KEV, EPSS, STIX, CVE) ──(fichiers fournis hors ligne)──▶ priorisation, détection
```

Tout ce qui vient d'un système surveillé est **non fiable** : journaux, noms d'hôtes, messages, heures annoncées. Il en va de même pour les flux de renseignement et pour la sortie d'un éventuel modèle de langue.

## 3. Menaces et mesures

| Menace | Mesure | Où |
|---|---|---|
| opérateur malveillant qui vise une cible hors mandat | point de décision Cedar, mandat signé par le client, contrôleur de sortie, actifs hors périmètre jamais ajoutés | `policy`, `mandate`, `egress` |
| réponse automatique inadaptée (coupure d'un service critique) | toute réponse = L5, deux approbations dont une client, durée bornée, plan de retour arrière ; hôtes `critical` jamais en automatique, hôtes `fragile` jamais isolés ; sujets protégés | `respond` ([BLUE-REPONSE.md](BLUE-REPONSE.md)) |
| évènements forgés pour provoquer une réponse contre un tiers | une réponse ne vise que des actifs du client ; une adresse extérieure n'est qu'un paramètre d'un blocage chez le client | `respond` |
| capteur usurpé (UDP falsifié) | syslog sur TLS mutuel, identité déclarée par capteur, attribut `sensor` | `connect` ([BLUE-CAPTEURS.md](BLUE-CAPTEURS.md)) |
| aveuglement : capteur coupé, journalisation désactivée, inondation | alerte de perte de visibilité, règle d'effacement de traces, alerte de saturation, débits bornés et pertes comptées | `detect`, `monitor` |
| contournement par l'heure annoncée | fenêtres sur l'heure de réception GHOST | `monitor`, `detect` |
| falsification du registre | chaîne de hachage, points de contrôle signés, ancrage chez le client, `ghost-verify` | `audit` |
| registre indisponible pendant un incident | arrêts appliqués quand même et inscrits au journal local d'urgence signé, rapprochés ensuite ; aucune autre action sans registre | `emergency` |
| altération d'une pièce d'investigation | empreinte SHA-256 vérifiée à chaque lecture, chaîne de conservation journalisée | `cases` |
| moteur compromis ou bogué | processus enfant isolé sans réseau, jeton à usage unique, durée courte | `isolation`, `orchestrator` |
| usurpation d'approbateur | signatures liées à la demande exacte ; L4/L5 refusées sans vérificateur fort (D19) | `approval` |
| injection d'instructions dans les journaux pour tromper l'assistant | données non fiables citées, jamais suivies ; motifs signalés ; l'assistant n'agit sur rien ; un modèle n'écrit que si chaque phrase cite des faits | `analyst` ([BLUE-ASSISTANT.md](BLUE-ASSISTANT.md)) |
| renseignement empoisonné ou périmé | champs validés et bornés, texte libre ignoré, fraîcheur affichée, aucune action déclenchée par un indicateur isolé | `vulnprio`, `intel` |
| fuite de données client | journal sans contenu (comptes, empreintes), lecture par organisation, consultations journalisées, aucun envoi hors de l'instance | `ctl`, `store`, `cases` |
| compromission de la chaîne de mise à jour | dépendances épinglées (`go.sum`), `govulncheck`, binaire statique | CI |

## 4. Menaces résiduelles (hors de portée du code)

- Clé de signature du registre logicielle : un module matériel (HSM) est prévu (D11).
- Approbations fortes L4/L5 : le vérificateur FIDO2 reste à brancher (D19).
- Les pièces d'investigation ne sont pas chiffrées au repos : décision ouverte (D53).
- Les points d'application des clients (pare-feu, service d'identité) sont hors du contrôle de GHOST.
- Un audit de sécurité indépendant de GHOST reste à faire avant tout client réel.
