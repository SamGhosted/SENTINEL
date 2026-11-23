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

## Vues

| Vue | Contenu |
|---|---|
| Commandement | indice de sécurité, risque global, maturité, configuration, couverture NIS2, activité défensive 24 h, **bouclier Apicu à 8 anneaux**, constats par gravité et par volet, échéances NIS2, constats prioritaires (ce qui se corrige d'abord), mises à jour à appliquer |
| SOC | situation, flux d'événements en direct, bouclier, sources et règles les plus actives, alertes Blue Team (démon) |
| NOC | agents Apicu (en ligne, version de politique, mode des 8 couches), domaines et messagerie, hôtes, santé du démon |
| SIEM | recherche dans les événements (texte, couche, action), histogramme 24 h, détail des règles WAF déclenchées |
| Apicu | réglage des 8 couches par agent (bloquer / apprendre / arrêt), paranoïa WAF, signature et publication ; création d'agent ; jeton d'accès zéro confiance |
| Audit | dépôt par glisser-déposer (relevés, réponses, constats d'outils), conformité de configuration, tous les constats filtrables |
| Vulnérabilités | analyse authentifiée par hôte : mises à jour à faire, CVE corrigées, exploitées (KEV) |
| Conformité | NIS2 article 21, assurance cyber, ISO 27001 (93 contrôles) |
| Incidents NIS2 | déclaration, échéances 24 h / 72 h / 1 mois / RGPD avec progression, brouillons, envoi enregistré |
| Gouvernance | PSSI, dossier de préparation EBIOS RM |
| Rapports | rapport de cabinet scellé, téléchargement |
| Journal signé | toutes les actions, registre **revérifié** à chaque affichage |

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

- Les alertes Blue Team s'affichent quand le démon `ghostd` est relié (`-ghostd-sock`) ; les actions Blue (cas, réponses) restent dans la ligne de commande sous le point de décision.
- Une instance de console par client (cohérent avec la règle « une instance par client »).
- Les sessions sont en mémoire : un redémarrage déconnecte tout le monde.
