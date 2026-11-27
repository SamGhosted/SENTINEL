# Évolutions demandées après les tests du laboratoire (25/11/2026)

Ce document reprend les notes du propriétaire du projet, prises pendant les tests et regroupées par thème. Il complète [CORRECTIONS-A-FAIRE.md](CORRECTIONS-A-FAIRE.md) : celui-ci recense les défauts constatés, celui-là les nouvelles capacités attendues. Les numéros E1, E2… servent de références dans les commits.

## Principe général

GHOST fonctionne déjà bien, mais il doit aller plus en profondeur. Il doit être plus précis dans ses résultats, plus autonome, avec moins de commandes à taper et plus d'interface. Et il doit être lui-même exemplaire en matière de sécurité.

## E1 – Tout faire depuis l'interface, avec un assistant

- Toutes les commandes utilisées pendant les tests doivent devenir des actions de la console : installer un agent, lancer une évaluation, mettre à jour les bases, créer l'autorité et les certificats, lever un bannissement, etc.
- Pour ne pas multiplier les boutons, prévoir un **assistant** qui guide l'utilisateur pas à pas : « je veux auditer un serveur », « je veux protéger un site », etc. Il explique chaque étape, vérifie les prérequis et propose l'action suivante.
- Constat d'origine : sans accompagnement, un utilisateur ne peut pas deviner les commandes à taper.

## E2 – Collecte automatique, sans copier-coller

- GHOST est dans le même réseau que les machines : il doit récupérer lui-même les informations, sans copie manuelle de fichiers JSON.
- Plusieurs moyens possibles :
  - **sans agent**, avec des identifiants confiés à GHOST et rangés dans un coffre chiffré : SSH pour Linux, WinRM pour Windows, SNMPv3 et API pour les équipements réseau ;
  - **avec un agent léger** installé sur les machines ;
  - planification des collectes (quotidienne, hebdomadaire).
- Toujours dans le cadre autorisé : les machines et les identifiants sont déclarés par l'administrateur, et chaque collecte est journalisée avant d'être lancée.

## E3 – Cartographie et tableau de bord des équipements

- Une carte du réseau : routeurs, commutateurs, pare-feu, serveurs, postes, imprimantes, avec une icône par type et par système (Windows, Ubuntu, Cisco…).
- Un clic sur un équipement affiche :
  - ses adresses IP et MAC ;
  - son système et sa version ;
  - ses logiciels installés et ses services ;
  - **ses vulnérabilités et faiblesses**, si l'administrateur l'autorise ;
  - ses recommandations de correction.
- Pour un hyperviseur (Proxmox, VMware ESXi, Hyper-V), on voit **les machines virtuelles qu'il héberge**, chacune avec sa propre fiche.
- Des métriques en temps réel, de type Grafana : processeur, mémoire, disque, réseau et flux, sur des graphiques soignés et lisibles.

## E4 – Surveillance en temps réel et détection d'anomalies

- GHOST surveille en continu ce qui se passe dans le réseau : activité suspecte, consommation anormale (processeur, réseau, disque), nouvelle machine inconnue, service qui apparaît, flux inhabituel.
- Il apprend le comportement normal de chaque équipement, puis alerte quand il s'en écarte.
- Les alertes s'affichent dans le SOC et le NOC, avec une explication et la réponse proposée.

## E5 – Audits plus profonds

- **Web** : au-delà des certificats, identifier les technologies employées (langage, framework, serveur, CMS et leurs versions) et indiquer si ces versions sont encore maintenues et sûres. Ajouter les en-têtes de sécurité, les fichiers exposés et TLS (voir C17 à C19), le tout accessible depuis l'interface.
- **Systèmes** : pour chaque version (Windows 10, Ubuntu 20.04…), indiquer si l'éditeur la maintient encore et si des vulnérabilités sont publiées, avec la mise à jour à faire.
- **Équipements réseau** : modèle et version du firmware (Cisco, Fortinet, MikroTik…), puis rapprochement avec les vulnérabilités publiées.
- **Avis des fournisseurs** : en plus des bases générales (NVD, OSV), consulter les avis de sécurité publiés par les constructeurs et éditeurs, ainsi que ceux du CERT-FR, pour signaler une faille que l'administrateur ne connaît pas encore.
- Chaque constat est accompagné de **propositions de correction et d'amélioration** concrètes et adaptées, et non d'un texte générique.

## E6 – Apicu au-delà des sites web

- Apicu ne doit pas protéger que les sites web, mais aussi **les autres équipements du réseau** : serveurs, postes, services internes et équipements réseau.
- Il doit pouvoir expliquer sur quoi reposent ses règles, et les compléter.

## E7 – Sécurité de GHOST lui-même

- GHOST est un outil de sécurité : il ne doit pas devenir la porte d'entrée vers ses clients. Il doit être très bien durci et résister aux attaques.
- Il a besoin d'un **système de protection interne, séparé** de ce que voient les utilisateurs. Seul l'administrateur général de GHOST y a accès, sur un tableau de bord en temps réel :
  - connexions et tentatives ;
  - flux et métriques ;
  - intégrité des programmes et du registre d'audit ;
  - alertes.

## E8 – Fonction de type antivirus

- En combinant ses fonctions existantes (collecte, vulnérabilités, détection), GHOST doit pouvoir jouer aussi le rôle d'antivirus et de détection sur les machines : repérer des fichiers ou des processus malveillants, puis alerter et proposer une réponse.
