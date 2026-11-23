# Blue Team pour les PME européennes : NIS2, conformité, domaine

Branche : `claude/ghost-blue-pme-europe`. Ajouts uniquement : rien de l'existant n'est modifié. Cible : PME européennes ; ces outils s'ajoutent à la chaîne Blue Team existante (collecte, détection, dossiers, réponse encadrée).

## 1. Registre d'incidents NIS2 (`ghost-nis2`)

Aide à respecter l'article 23 de la directive NIS2 (UE 2022/2555) et l'article 33 du RGPD.

| Rapport | Échéance | Destinataire (France) |
|---|---|---|
| Alerte précoce | 24 h après la prise de connaissance | ANSSI (CERT-FR) |
| Notification d'incident | 72 h après la prise de connaissance | ANSSI (CERT-FR) |
| Rapport final | 1 mois après la notification (rapport d'avancement si l'incident n'est pas clos) | ANSSI (CERT-FR) |
| Violation de données personnelles | 72 h après la prise de connaissance | CNIL |

```
ghost-nis2 init   -register reg.json -entity "Exemple SARL"
ghost-nis2 open   -register reg.json -id INC-1 -title "Rançongiciel" -aware-at 2026-11-20T08:00:00Z -operator RSSI
ghost-nis2 update -register reg.json -id INC-1 -operator RSSI -set severe_disruption=oui -set malicious=oui -set personal_data=non
ghost-nis2 status -register reg.json                  # échéances : fait, à faire, en retard
ghost-nis2 draft  -register reg.json -id INC-1 -kind early-warning   # brouillon en français
ghost-nis2 sent   -register reg.json -id INC-1 -kind early-warning -at 2026-11-21T07:00:00Z -operator RSSI
```

- Le caractère « important » d'un incident est une décision juridique : GHOST indique les critères de l'article 23, paragraphe 3, qui sont remplis, sans trancher. **Tant que l'importance n'est pas établie, les délais courent.**
- Les brouillons signalent chaque élément manquant par « À COMPLÉTER ». **GHOST n'envoie rien** : l'entité dépose elle-même ses rapports, puis enregistre l'envoi.
- Chaque modification du registre est journalisée avant d'être appliquée (registre `nis2-ledger`) ; le journal garde le fait et la date, pas le contenu des champs.
- Transposition : les autorités et les modalités exactes dépendent de la loi nationale ; les valeurs par défaut (ANSSI, CNIL) se changent à l'initialisation.

## 2. Conformité NIS2 et dossier assurance (`ghost-pme conformite`)

Rapproche les audits existants (revue organisationnelle `orgaudit`, revue de configuration `confaudit`, contrôle du domaine) de :
- les **10 mesures de l'article 21, paragraphe 2, de NIS2** (a à j) ;
- les **exigences courantes des assureurs cyber** : double authentification, sauvegardes hors ligne, EDR, correctifs, comptes d'administration, sensibilisation, plan de réponse, journaux, messagerie protégée.

```
ghost-pme conformite -framework nis2 -org reponses.json -config srv1.json,ad.json
ghost-pme conformite -framework assurance -org reponses.json -domain-report domaine.json
```

Chaque exigence est « couvert », « partiel », « écart » ou « non évalué », avec les preuves et les manques. Une réponse sans preuve est indiquée « déclaré ». C'est une aide à la préparation, pas une certification. Le libellé des exigences d'assurance varie selon les assureurs.

## 3. Domaine et messagerie (`ghost-pme domain`)

```
ghost-pme domain -domain exemple.fr -operator "A. Martin" [-format json -out domaine.json]
```

- **SPF**, **DMARC**, **MTA-STS** : protection contre l'envoi de faux courriels au nom de l'entreprise (fraude au président, fausses factures).
- **Certificat** du site (domaine et www) : expiration, nom couvert, chaîne reconnue.
- **Domaines ressemblants** (lettres omises, doublées, inversées ou ressemblantes, autres extensions) : seulement **résolus**, jamais contactés ; un domaine enregistré est « à examiner », pas déclaré malveillant.
- Lecture seule de données publiques, journalisée avant toute requête.
- **Échec prudent** : si le réseau bloque les requêtes DNS TXT ou MX, les contrôles de messagerie sont « non évalués », jamais signalés comme absents. Ce cas s'est produit dans l'environnement de développement, d'où cette règle.

## Pour l'intégration (à faire par toi)

1. Sous-commandes `ghostd` si tu préfères aux binaires séparés.
2. Rapport de cabinet : ajouter en annexe le tableau NIS2 article 21 et le dossier assurance (`conformite.Evaluate`).
3. Blue Team : ouvrir automatiquement une entrée du registre NIS2 quand un dossier (`internal/blue/cases`) atteint la gravité « critique », et alerter quand une échéance approche (`notify`).
4. Planifier `ghost-pme domain` chaque semaine (unité systemd, comme `ghost-intel.timer`) et notifier les changements (nouveau domaine ressemblant, certificat proche de l'expiration).
