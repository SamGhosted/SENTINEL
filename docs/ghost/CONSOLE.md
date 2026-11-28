# Console unifiée GHOST — centre de commandement

Branche : `claude/ghost-unifie` (contient aussi l'intégration des 9 branches précédentes).

Un seul outil, une seule interface, un seul espace de travail, un seul journal : la console relie **tous** les modules de GHOST.

## Comment les modules travaillent ensemble

```
          relevé d'un collecteur ──► audit de configuration ──┐
                         └──────► analyse authentifiée (paquets) ─┤
   réponses au questionnaire ──► revue organisationnelle ─────────┤
 ZAP / Nuclei / Trivy (import) ──► constats outils ───────────────┤──► constats communs
                                                                  │       │
                  agents Apicu ──► événements SOC/SIEM ◄──────────┘       ├─► indice de sécurité, risque
                     ▲                                                     ├─► conformité NIS2 / assurance / ISO 27001 (DdA)
     politiques signées (8 couches) ◄── console                            ├─► PSSI, dossier EBIOS RM
                                                                           ├─► rapport de cabinet scellé
          démon ghostd (mandats, moteurs, Blue Team) ◄── relais console   └─► registre NIS2 (incidents, échéances)
```

Un relevé déposé une fois alimente la configuration, les vulnérabilités, la conformité, la déclaration d'applicabilité, le dossier EBIOS et le rapport. La console est aussi **le SaaS** auquel parlent les agents Apicu (adresse séparée, HTTPS) ; un utilisateur connecté (donc authentifié avec MFA) obtient directement son jeton d'accès de couche 8.

## Espaces et vues

L'interface est organisée en **7 espaces**, chacun avec ses onglets. Le menu s'adapte au rôle (un lecteur ne voit pas les actions d'écriture) et au **mode** choisi : *Direction* (langage simple, espaces techniques masqués) ou *Analyste* (tout). Les adresses sont de la forme `#espace/onglet` ; les anciens liens (`#parc`, `#soc`…) restent valides.

| Espace | Onglets | Pour qui |
|---|---|---|
| **Accueil** | Synthèse (posture, *à faire maintenant*, indicateurs cliquables, panneaux personnalisables) · Direction (tendance sur 12 mois, 5 risques principaux, PDF scellés) · Assistant (réseaux autorisés, parcours guidés, actions, exécutions) | tous |
| **Évaluer** (Red) | Campagnes (demande guidée : mandat, moteur, technique, cibles, niveau plafonné par le mandat, justification ; historique) · Approbations (file des demandes L4/L5, double approbation signée hors ligne) · Mandats (liste, publication d'un mandat signé) | analyste |
| **Résultats** | Constats · Parc (carte **3D** ou 2D, fiche de l'équipement) · Vulnérabilités · Surface exposée · Certificats · Code source (dépôt d'un rapport, revue) | tous |
| **Surveiller** (Blue) | Alertes (détection, flux Apicu, bouclier) · Recherche · Supervision (agents, domaines, santé du démon) · Astreinte (prise en charge, réglage de la chaîne) | analyste |
| **Agir** | Corrections (responsable, échéance, état, acceptation motivée du risque) · Sauvegardes (préparation aux rançongiciels, tests de restauration) · Incidents NIS2 | direction et analyste |
| **Conformité** | Référentiels (NIS2, assurance, ISO 27001) · Gouvernance (PSSI, EBIOS RM, sommaire) · Rapports (rapport de cabinet scellé, PDF) | direction |
| **Administration** | Import · Protection Apicu · Bases · Journal · Préférences | admin, préférences pour tous |

### L'espace Évaluer ne contourne rien

La console **ne décide rien** pour les évaluations : elle relaie chaque opération à `ghostd` sous l'identité de l'utilisateur connecté (jamais une autre, quoi que contienne la requête). `ghostd` applique le point de décision (mandat, périmètre, niveau, horaires, préproduction pour L5 — D57), la double approbation et son propre journal. La console journalise aussi l'action **avant** de la relayer (refus si le journal est indisponible). Une approbation à partir de L4 porte une signature Ed25519 faite **hors ligne** : la clé privée de l'approbateur ne passe jamais par le navigateur ni par la console. Le bouton **Arrêt d'urgence** est visible en permanence dans la barre du haut pour qui peut l'engager.

### Navigation et réglages

- **Palette de commandes** : `Ctrl + K` (ou `/`) pour aller à une vue, lancer une action (thème, mode, taille du texte, arrêt d'urgence) ou retrouver un équipement par son nom ou son adresse.
- **Ordinateur** : menu latéral repliable. **Mobile** : barre inférieure (Accueil, Évaluer, Résultats, Surveiller, « Plus »), sous-onglets défilants, tableaux affichés en cartes.
- **Préférences** (Administration › Préférences, ou menu du compte), mémorisées dans le navigateur : thème (système, sombre, clair, contraste élevé), taille du texte (90 à 125 %), densité, animations, fond animé, actualisation automatique (jamais, 15 s, 30 s, 1 min), menu replié, panneaux de l'accueil affichés et ordonnés (boutons monter/descendre, sans glisser-déposer). La langue se règle dans le menu du compte.

### Parc 3D

Moteur 3D **écrit pour GHOST** (WebGL 1, aucune bibliothèque, aucun script externe) : équipements regroupés par sous-réseau, machines virtuelles en orbite autour de leur hyperviseur, couleur par type ou par gravité du pire constat, équipements absents atténués. Glisser pour tourner, molette ou pincement pour zoomer ; au clavier : flèches, `+`/`−`, `N`/`P` pour passer d'un équipement à l'autre, `Entrée` pour ouvrir sa fiche. Le rendu s'arrête quand la vue est hors écran ou l'onglet caché ; sans WebGL, en cas de perte du contexte graphique ou avec les animations réduites (pas de rotation automatique), la **carte 2D** prend le relais. Le tableau des équipements, juste dessous, donne la même information pour les lecteurs d'écran.

## Sécurité

- Comptes : mot de passe (bcrypt) **et** code TOTP obligatoires ; 5 échecs verrouillent 15 minutes ; temps de réponse identique pour un compte inconnu.
- Rôles : `admin` (tout, dont politiques Apicu), `analyste` (analyses, incidents, rapports), `lecteur`.
- Sessions : cookie `HttpOnly`, `Secure`, `SameSite=Strict`, 8 h au plus, 30 min d'inactivité ; jeton anti-falsification sur toute modification.
- Chaque action est **journalisée avant d'être appliquée** dans un registre signé Ed25519 (point de contrôle signé après chaque entrée) ; journal indisponible = action refusée.
- HTTPS obligatoire (certificat auto-signé créé au premier lancement si aucun n'est fourni) ; politique de sécurité du contenu stricte, aucun script ni police externe, tout le contenu inséré comme texte.
- Bibliothèques : `pquerna/otp` (Apache-2.0) et `golang.org/x/crypto/bcrypt`, intégrées au dépôt.

## Essais réalisés

Scénario complet automatisé : initialisation, connexion par l'interface avec code TOTP réel, mauvais mot de passe refusé (401), modification sans jeton refusée (403), dépôt d'un relevé Linux réel (configuration 76/100, 1 704 vulnérabilités dont 608 corrigeables), questionnaire, constats ZAP, incident NIS2, création d'un agent Apicu, **agent réel** devant un site, trafic légitime (40/40 servis) et attaques depuis 6 adresses (toutes bloquées, détail des règles WAF dans le SIEM), contrôle de domaine, rapport scellé généré depuis l'interface, captures des 12 vues sans erreur.

Défauts trouvés par ce scénario et corrigés : un visiteur légitime banni à cause des fuites du **serveur** (l'escalade ne compte plus que ce que le visiteur envoie) ; agent créé en HTTPS obligatoire alors que le site est en HTTP (choix ajouté) ; constats prioritaires mal ordonnés ; règle WAF affichée sans le détail des détections.

## Démarrage

```
ghost-console init  -workspace /var/lib/ghost/console -org "Client" -admin sam
ghost-console serve -workspace /var/lib/ghost/console -org "Client" -addr 127.0.0.1:8770 \
    [-agents-addr 0.0.0.0:8443] [-cert … -key …] [-ghostd-sock /var/lib/ghost/ghostd.sock]
ghost-console user-add -workspace /var/lib/ghost/console -name lea -role lecteur
```

## Limites

- Les espaces Évaluer et Surveiller (alertes, astreinte, santé) demandent le démon `ghostd` relié (`-ghostd-sock`). Les actions Blue avancées (cas d'investigation, réponses) restent dans la ligne de commande sous le point de décision.
- La rédaction et la signature d'un mandat, comme la signature d'une approbation L4/L5, se font hors de la console, par conception.
- Une instance de console par client (cohérent avec la règle « une instance par client »).
- Les sessions sont en mémoire : un redémarrage déconnecte tout le monde.
