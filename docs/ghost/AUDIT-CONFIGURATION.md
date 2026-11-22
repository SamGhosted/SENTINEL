# Audit de configuration (GHOST)

Volet « revue de configuration » d'une évaluation de sécurité autorisée, comme le pratique un cabinet d'audit : comparer la configuration réelle des systèmes aux référentiels reconnus (CIS Benchmarks, guides ANSSI, recommandations des fournisseurs cloud).

## Principe

1. Le client exécute **lui-même** un collecteur fourni par GHOST (`ghost/collectors/`), sous un compte de son choix. Les collecteurs **lisent seulement** : aucune modification, aucun secret exporté.
2. Le collecteur écrit un export JSON `ghost.confcollect.v1`.
3. GHOST analyse l'export hors ligne : il ne détient jamais les identifiants du client et n'agit pas sur ses systèmes. L'empreinte SHA-256 de l'export figure dans le rapport (preuve).

| Plateforme | Collecteur | Prérequis |
|---|---|---|
| Linux | `collect-linux.sh` | sh POSIX, root conseillé |
| Active Directory | `collect-ad.ps1` | module ActiveDirectory (RSAT), compte du domaine |
| Windows | `collect-windows.ps1` | PowerShell administrateur |
| AWS | `collect-aws.sh` | aws CLI + jq, rôle `SecurityAudit` |
| Azure | `collect-azure.sh` | az + jq, rôles Reader et Security Reader |

## Utilisation

```
ghostd confaudit -list [-platform linux]                     # les contrôles et leurs références
ghostd confaudit -in srv1.json,ad.json                        # rapport en français
ghostd confaudit -in srv1.json -format json                   # résultat complet
ghostd confaudit -in srv1.json -format findings               # constats GHOST communs (pour le rapport consolidé)
```

## Règles d'évaluation

- Chaque contrôle donne : conforme, non conforme, sans objet, ou **non évalué** quand la donnée manque. Une donnée absente n'est **jamais** comptée comme conforme.
- Chaque résultat affiche la valeur constatée (preuve), le risque, la correction et la référence (document et section ; pas de numéro de règle inventé).
- Niveaux : critique, élevé, moyen, faible (critique et élevé deviennent des constats « high »).
- Note de conformité sur 100, pondérée (critique 10, élevé 5, moyen 2, faible 1), calculée sur les seuls contrôles évalués.

## Couverture actuelle (67 contrôles)

- Linux (20) : SSH, comptes, sudo, mises à jour, pare-feu, journalisation, noyau, services, montages.
- Active Directory (17) : politique de mots de passe, krbtgt, comptes à privilèges, Kerberos (SPN, pré-authentification, délégation), LAPS, LDAP, NTLM, SMBv1, niveau fonctionnel, stratégie d'audit.
- Windows (11) : correctifs, pare-feu, Defender, BitLocker, SMB, RDP, administrateurs locaux, LSA, journalisation PowerShell, exécution automatique.
- AWS (11) et Azure (8) : MFA, clés, journaux, stockage public, ports d'administration ouverts, chiffrement, détection.

## Limites

- L'audit voit la configuration à la date du relevé.
- Les collecteurs PowerShell, AWS et Azure n'ont pas pu être exécutés dans l'environnement de développement (pas de Windows ni de compte cloud) : à valider sur un environnement réel avant la première mission. Le collecteur Linux a été exécuté.
- `identity.admins_without_mfa` (Azure) demande Microsoft Graph : à renseigner depuis le centre d'administration Entra, sinon « non évalué ».
- Ce volet complète, sans les remplacer, les tests techniques et la revue organisationnelle.
