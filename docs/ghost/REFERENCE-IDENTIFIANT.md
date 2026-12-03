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

## 2. Principe : une référence, jamais le secret (propriété réelle)

La requête transporte une **poignée opaque** (handle) non secrète, pas la valeur.
Un **courtier** résout la poignée en secret, côté instance, et rend un
**injecteur aveugle** : le moteur l'applique à sa requête sortante **sans jamais
recevoir la valeur comme donnée** à journaliser ou stocker.

Précision de conception importante (vérifiée sur `egress/handoff.go`) :
l'isolation remet à l'enfant le **socket déjà connecté** (descripteur de
fichier) ; **c'est l'enfant qui écrit les octets HTTP**. Le parent ne peut donc
pas injecter l'en-tête dans le flux après la remise. La valeur passe donc
nécessairement, brièvement, dans le processus enfant au moment de construire la
requête. La propriété atteignable — et tenue par le courtier — est :

> le **code moteur** ne reçoit la valeur que via le callback `set` de
> `Injector.Apply` ; elle n'apparaît dans aucune preuve, aucun journal, aucun
> champ retenu, aucune erreur. La résolution traverse la frontière de contrôle
> (via l'`Opener`/`Controller`, comme `Journal` aujourd'hui), pas le coffre lui-
> même, auquel l'enfant n'accède jamais.

```
Opérateur → provisionne l'identifiant du compte TÉMOIN dans le coffre de
            l'instance (hors Git), référencé par une poignée dans le mandat
Mandat    → déclare la ou les poignées + leur portée (hôte, compte témoin)
Point de décision → autorise la poignée pour (technique, niveau)
Requête   → porte la POIGNÉE (non secrète) dans ses Params, déjà couverts par
            l'empreinte de requête liée au jeton — donc PAS de champ nouveau
            dans ExecutionToken (internal/model non modifié)
Courtier  → résout la poignée → injecteur, vérifie l'hôte ∈ portée (fail closed)
Moteur    → applique l'injecteur à sa requête, sans voir la valeur comme donnée
Isolation → le moteur s'exécute en enfant sans accès au coffre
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

## 5. Mécanisme (courtier codé ; câblage à finir)

**Pas de modification d'`internal/model`.** La poignée (non secrète) voyage dans
les `Params` de la `model.ActionRequest`, déjà couverts par `CheckedDigest` et
donc liés au jeton signé. Cela évite de toucher le cœur du modèle de confiance.

Courtier **`internal/credbroker`** (codé) :

```go
type Injector interface {
    Apply(set func(name, value string)) // la valeur ne transite que par set
    Describe() Descriptor               // handle, hôte, schéma — jamais la valeur
}
type Resolver interface { Resolve(handle, host string) (Injector, error) }
```

- Implémentation `VaultResolver` au-dessus d'`internal/vault` : la poignée est
  l'`ID` d'entrée de coffre ; l'hôte de la requête doit être **dans la portée**
  déclarée (hôte exact, ou CIDR contenant l'IP) sinon **refus**. `Bearer` si
  l'entrée porte un jeton, `Basic` si identifiant/mot de passe.
- Erreurs **sans valeur** : `ErrUnknownHandle`, `ErrOutOfScope`,
  `ErrNoCredential`. La valeur n'est jamais retournée, journalisée ni mise en
  erreur ; `AuditData(Describe())` donne les champs de journal (poignée, hôte,
  schéma).
- Le coffre stocke les identifiants témoins **hors Git** (chiffré,
  `internal/vault`).
- Minimisation : un identifiant par compte témoin, portée la plus étroite, durée
  de vie du mandat.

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

## 7. Décisions actées et point restant

Actées (porteur de projet, 2026-12-02) :

1. **Niveaux L3 et L4.** Variante témoin-contre-témoin en **L3** quand elle ne
   fait que *lire* sans écrire d'état ni toucher de donnée réelle ; preuve en
   lecture plus poussée en **L4** sous R6.
2. **Courtier = `internal/vault`** (via `credbroker.VaultResolver`).

Actée (porteur de projet, 2026-12-02) — **frontière de remise** :

3. **L'identifiant résolu traverse vers l'enfant isolé.** Le secret est résolu
   **dans le parent** (courtier) puis transmis à l'enfant sur la trame `exec`,
   qui l'applique à sa requête et ne le retient jamais. L'isolation réseau reste
   entière (l'enfant n'a de réseau que via l'egress parent) ; le secret en clair
   entre dans le bac à sable — admis en **L5 préproduction**, témoin-contre-
   témoin. Alternative écartée : faire tourner la technique côté parent sans
   isolation.

## 8. État d'implémentation

- **`internal/credbroker`** : courtier codé et testé (résolution de poignée,
  portée par hôte/CIDR, `Bearer`/`Basic`, fail-closed, valeur jamais retournée
  — test qui vérifie que le secret n'apparaît que dans le callback d'`Apply`).
  **Adaptateur livré** : `credbroker.RequestResolver` transforme un `Resolver`
  en résolveur parent (poignée lue dans `Params[cred_handle]`, hôte dans
  `Params[host]` ou première cible), fail-closed. Tests inclus.
- **Mécanisme de remise livré et prouvé de bout en bout** :
  - `app.Config.CredentialResolver` injecté dans tout moteur qui l'accepte ;
  - l'enveloppe d'isolation (`isolation.Engine.SetCredentialResolver`) résout
    côté parent et pose l'en-tête résolu sur la trame `exec` (`execBody.Auth`) ;
  - l'enfant applique l'en-tête au moteur (`SetAuthHeader`) **juste avant**
    `Execute`, sans le retenir ;
  - `webactive.SetAuthHeader` ajoute l'en-tête à sa requête, **gardé contre
    l'injection CR/LF**, jamais journalisé ni mis dans la preuve.
  - **Test de bout en bout** (`internal/isolation`) : un identifiant résolu dans
    le parent atteint le moteur dans l'enfant **et n'apparaît pas au journal**.
- **`internal/model`** : **non modifié** (poignée dans les `Params` signés ;
  l'identifiant résolu ne touche jamais la requête journalisée/digérée).
- **Reste (provisionnement opérateur, pas du code à deviner)** : ouvrir le
  **coffre** des comptes témoins (`internal/vault`, passphrase hors Git) et poser
  `app.Config.CredentialResolver = credbroker.RequestResolver(...)` dans le
  daemon ; cycle de compte témoin au mandat (poser → prouver → retirer →
  vérifier). Aucune donnée réelle de client n'est lue (témoin contre témoin).
