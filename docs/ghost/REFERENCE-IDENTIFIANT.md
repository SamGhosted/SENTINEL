# Référence d'identifiant sûre dans le jeton — conception (D61, D62)

*Chantier applicatif ([FEUILLE-DE-ROUTE-RED.md](FEUILLE-DE-ROUTE-RED.md),
décisions D61/D62). Relève de **R6 / L5 préproduction**
([PREUVE-IMPACT.md](PREUVE-IMPACT.md), [VALIDATION-ACTIVE.md](VALIDATION-ACTIVE.md)).
**Conception seulement** : aucun code n'est écrit avant revue. Vocabulaire neutre
([GLOSSAIRE.md](../GLOSSAIRE.md)).*

## 1. Le problème

L'IDOR authentifié inter-comptes et les flux authentifiés exigent qu'un moteur
**présente un identifiant** (jeton de session, clé d'API, cookie) à la cible. Or
aujourd'hui :

- `model.ExecutionToken` **ne porte aucun champ d'identifiant** ;
- un moteur **ne doit jamais détenir de secret** (règle GHOST : aucun secret dans
  Git, minimisation des secrets) ;
- lire l'objet d'un **vrai** compte client reviendrait à lire une **donnée
  réelle**, interdit par D57/§13.

Le moteur `webactive` a donc volontairement reporté la variante authentifiée
(voir `TechniqueBOLA`) faute d'un mécanisme sûr.

## 2. Principe : une référence, jamais le secret

Le jeton transporte une **poignée opaque** (handle), pas la valeur du secret. Le
secret est injecté **au moment de l'egress** par un courtier de secrets, pour
l'hôte et la portée exacts de la requête. **Le moteur ne voit jamais la valeur**,
exactement comme il ne compose jamais lui-même une connexion réseau
(`egress.Opener`) : ici, il ne lit jamais l'identifiant, l'egress l'injecte.

```
Opérateur → provisionne l'identifiant du compte TÉMOIN dans le coffre de
            l'instance (hors Git), référencé par une poignée dans le mandat
Mandat    → déclare la ou les poignées + leur portée (hôte, compte témoin)
Point de décision → autorise la poignée pour (technique, niveau) ; mint le jeton
Jeton     → porte CredentialRef{Handle, Host, Scope} signé (pas de valeur)
Egress    → résout la poignée via le courtier, injecte l'en-tête d'authentification
            pour CET hôte uniquement, lié à l'empreinte de la requête
Isolation → le moteur s'exécute en enfant sans réseau ni accès au coffre
```

## 3. Posture bénigne : témoin contre témoin

Comme pour le BOLA non authentifié (objet témoin vs identifiant inexistant), la
posture sûre est **compte témoin contre objet témoin** :

- l'opérateur crée, pour l'essai, **deux comptes témoins** (A et B) et un objet
  témoin appartenant à B, convenus au mandat ;
- le moteur présente l'identifiant de **A** et tente d'accéder à l'objet témoin
  de **B** ;
- un accès réussi prouve l'IDOR **sans toucher aucune donnée réelle de client**.

Cycle de vie du témoin (R6) : provisionner → prouver → retirer → **vérifier le
retrait**. Aucun compte ni objet réel de client n'est jamais sollicité.

## 4. Niveau d'autorisation

- Présenter un identifiant élève l'intrusivité au-dessus du simple GET anonyme.
  Même strictement témoin-contre-témoin, cela **écrit un état d'authentification**
  côté cible (session) et manipule un secret : à traiter sous **R6**, donc
  typiquement **L4 (preuve en lecture)**, voire **L5** si un flux écrit.
- Par D57, L5 est **préproduction seulement**, double approbation, campagne
  annoncée, journal avant exécution, retour arrière. Le point de décision refuse
  si une cible n'est pas en préproduction.
- Une variante strictement **L3** resterait envisageable **uniquement** si
  témoin-contre-témoin, sans aucune écriture d'état et sans lecture de donnée
  réelle — à trancher par le porteur de projet (§7).

## 5. Esquisse technique (à valider, non codée)

Ajout au modèle, signé dans le jeton :

```go
type CredentialRef struct {
    Handle string // poignée opaque vers le coffre de l'instance (jamais la valeur)
    Host   string // hôte unique auquel l'identifiant peut être présenté
    Scope  string // ex. "witness-account-A" ; portée convenue au mandat
}
// ExecutionToken.CredentialRefs []CredentialRef  (couvert par la signature)
```

Règles :

- **Le courtier vit côté egress/instance**, jamais dans le moteur isolé ; il
  résout `Handle → valeur` et n'injecte que pour `Host`, lié à l'empreinte de la
  requête. Poignée inconnue ou hôte différent → **refus (fail closed)**.
- Le **journal** inscrit la poignée et la portée, **jamais** la valeur ni
  l'en-tête résolu.
- Le coffre de l'instance stocke les identifiants témoins **hors Git**
  (cohérent avec `internal/vault` / la gestion de secrets existante).
- Minimisation : un identifiant témoin par compte témoin, portée la plus étroite,
  durée de vie du mandat.

## 6. Articulation avec l'existant

- **PREUVE-IMPACT.md (R6)** : ce mécanisme est un prérequis des moteurs R6 qui
  prouvent un impact authentifié ; il hérite de toutes ses règles (réversibilité,
  empreinte minimale, témoin, §13).
- **ANALYSE-AUTHENTIFIEE.md** : analyse authentifiée *en lecture d'inventaire*
  (paquets) ; distincte — ici il s'agit de présenter un identifiant **à une
  application web** pour prouver un contrôle d'accès défaillant.
- **webactive** : une fois le mécanisme disponible, la variante
  `bola-witness-check` authentifiée (compte A → objet témoin de B) pourra être
  ajoutée, au niveau décidé en §4.

## 7. Décisions à acter avant codage

1. **Niveau** de la variante témoin-contre-témoin : L3 strict (si aucune écriture
   d'état, aucune donnée réelle) ou d'emblée R6/L4+ ?
2. **Courtier de secrets** : réutiliser `internal/vault` ou un composant dédié à
   l'injection egress ?
3. **Forme de la poignée** et liaison exacte à l'empreinte de requête dans la
   signature du jeton.
4. Modèle de **provisionnement/retrait** des comptes témoins (manuel au mandat,
   ou automatisé sous contrôle ?).

Tant que ces points ne sont pas tranchés et ce document revu, **aucun code n'est
écrit** : manipuler des identifiants et modifier `ExecutionToken` touche le cœur
du modèle de confiance (`internal/model`, signalé en PR selon `CLAUDE.md`) et se
valide avant, pas après.
