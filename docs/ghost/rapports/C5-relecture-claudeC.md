# C5 – Relecture de la fusion de Claude-C

Périmètre : credbroker, transmission d'identifiants au processus isolé, collecteur hors bande (OOB), enveloppe « sceptique », moteur webactive (L3), credcheck.

## Corrigé (commit 0fbae18)
1. **Identifiant transmis hors périmètre** : la portée n'était vérifiée que sur le paramètre `host`, pas sur toutes les cibles (une plage entière pouvait recevoir l'identifiant). Désormais chaque cible doit être couverte par la portée de l'identifiant ; une plage n'est acceptée que si elle est entièrement contenue ; sinon refus (fail closed).
2. **Niveau** : un identifiant n'est remis qu'à une demande de niveau L5 (préproduction avec approbations signées, D57).
3. **Récepteur HTTP hors bande** sans délais : ajout de ReadHeaderTimeout, ReadTimeout, WriteTimeout, IdleTimeout et MaxHeaderBytes.

## Conforme
- webactive : toutes les techniques en L3 avec une description d'impact ; aucun accès réseau direct (webactive, oob, sceptique).
- Registre OOB plafonné ; le récepteur DNS ne répond qu'aux jetons connus.
- Le sceptique ne fait que baisser la confiance.

## À trancher avant branchement
- **credcheck** vérifie des secrets divulgués du client auprès d'API tierces (GitHub, GitLab, Slack, Stripe). Il ne doit pas être branché sans un consentement ou mandat explicite du client couvrant cette vérification.
- CredentialResolver et credcheck ne sont pas encore appelés par ghostd (code dormant).
