# Tout depuis l'interface, avec un assistant (E1)

La page **Assistants** de la console (`https://<console>/assistant/`) remplace les commandes tapées pendant le laboratoire. Elle utilise la session de la console : mêmes comptes, double authentification et jeton anti-falsification.

## Actions de la console

Chaque commande du labo devient une action.

| Action | Programme lancé | Rôle |
|---|---|---|
| Créer l'autorité interne | `ghost-trust ca init` | admin |
| Émettre le certificat de la console | `ghost-trust ca issue` | admin |
| Mettre à jour les bases (KEV, EPSS, distributions) | `ghost-updater once -force` (E21) : éditeur signé, sinon sources officielles | admin |
| Interroger OSV pour des paquets | `ghostd cve update` | analyste |
| Évaluer le réseau | `ghostd assess -i-own-this-network` | analyste |
| Signer, publier un mandat | `ghostd mandate sign`, `publish` | admin |
| Préparer les contrôles web | `ghostd autorun -prepare` | analyste |
| Voir, approuver une demande | `ghostd approval present`, `approve` | lecteur, analyste |
| Lancer les contrôles approuvés | `ghostd autorun -resume` | analyste |
| Créer et installer un agent Apicu | interne : jeton, politique initiale, commande d'installation à copier | admin |

Règles de sécurité :
- **Programme fixe, arguments construits par GHOST.** Chaque paramètre est validé par un motif qui commence par un caractère alphanumérique : aucune option ne peut être glissée dans une valeur. Seuls les programmes de GHOST, dans le répertoire `-bin`, peuvent être lancés.
- **Journalisé avant d'être lancé** (`console.action.<id>`), avec les paramètres. Un fichier déposé est journalisé par son empreinte, et la fin de l'exécution l'est aussi. Si le journal est indisponible, rien n'est lancé.
- **Les contrôles restent ceux des programmes.** Le démon garde son point de décision et son registre (mandat, campagne, approbations). L'évaluation demande la confirmation d'autorisation et ne porte que sur les réseaux confirmés. Une approbation est faite au nom de l'utilisateur connecté, et GHOST n'approuve jamais à sa place.
- Le résultat d'une évaluation est **versé dans la console** sous forme de jeux de constats. Le jeton d'un agent est affiché une seule fois ; il n'est gardé ni dans la liste des exécutions ni dans le journal.

## Assistant du premier lancement

1. **Confirmer les réseaux.** L'administrateur coche la déclaration d'autorisation. Les réseaux confirmés (au plus /16) sont journalisés (`assistant.networks.authorized`) et bornent l'évaluation.
2. **Créer l'autorité et les certificats.**
3. **Télécharger les bases.**
4. **Lancer la première découverte.**
5. **Proposer des accès** : agent Apicu, collecteurs en lecture, comptes SSH ou WinRM du coffre (E2).

Chaque étape s'affiche avec son explication et ses prérequis, cochée quand elle est faite, et l'assistant dit quelle est l'étape suivante.

## Assistants par objectif

- **Auditer un serveur** : découverte, relevé de configuration, croisement avec les CVE, rapport.
- **Protéger un site** : mandat, préparation des contrôles web, approbations, lancement, Apicu devant le site.
- **Surveiller le réseau** : démon relié, mandat, sources (syslog, agents, flux), alertes.
- **Préparer un audit NIS2** : questionnaire organisationnel, preuves techniques, conformité, registre des incidents.

## Installation

```
ghost-console serve … -bin /usr/local/bin -ghostd-data /var/lib/ghost -ghostd-sock /var/lib/ghost/ghostd.sock
```

La console lance les programmes sous son propre compte (`ghost`), comme les commandes `sudo -u ghost …` du guide du labo.

## Tests

`TestAssistantLabScenario` vérifie que, sans aucune commande tapée :
- les réseaux sont confirmés ;
- l'évaluation est lancée, avec les arguments attendus, et son résultat est versé ;
- l'agent est créé avec sa commande d'installation ;
- l'assistant avance.

Il vérifie aussi les refus :
- une évaluation hors des réseaux confirmés, ou sans confirmation ;
- une option glissée dans une valeur ;
- une action au-delà du rôle.

## Ce qui reste

- Le scénario complet sur le labo (critère de fin d'E1).
- Les liens vers la page Assistants depuis l'interface principale : `internal/console/web` est en cours ailleurs.
- Le coffre d'identifiants et les sources de télémétrie (E2, E4) : ils seront ajoutés au catalogue une fois leurs branches fusionnées.
- `ghost-updater` (E21, branche séparée) doit être installé pour l'action « Mettre à jour les bases ».
