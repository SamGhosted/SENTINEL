# GHOST — module blue : chasse aux menaces (palier D4)

*Quatrième sous-chantier du palier D. La détection (C2, D3) attend qu'une règle se déclenche. La chasse part de l'autre côté : un analyste formule une **hypothèse** (« un programme lancé sur un seul poste a peut-être été apporté par un acteur non autorisé »), la met à l'épreuve sur l'**historique** de l'entrepôt (D1) et regarde ce qui sort de l'ordinaire. GHOST garde les hypothèses, les rejoue à la demande et journalise chaque essai.*

Code :
- `ghost/internal/blue/hunt` : hypothèses, livre, exécutions, modèles ;
- `ghost/internal/blue/store/stack.go` : empilement ; nouveaux critères dans `query.go` ;
- `ghost/internal/ctl/blue_hunt.go` : opérations ;
- `ghost/cmd/ghostd/blue.go` : `ghostd blue hunt …`.

## 1. Une hypothèse

```json
{
  "id": "rare-processes",
  "title": "Programs started on few hosts",
  "hypothesis": "A program started on a single host, or only a few times, may be a tool an unauthorized actor brought in.",
  "attack": ["T1105", "T1059"],
  "org": "acme",
  "query": {"kinds": ["process"]},
  "lookback_hours": 168,
  "stack": ["process", "host"],
  "top": 20
}
```

- `query` reprend les critères de `blue query` (D1) : types, actions, résultats, source, hôte, compte, adresses. D4 y ajoute :
  - `dst_port` ;
  - `process` (sans tenir compte de la casse) ;
  - `attrs` : un attribut doit avoir la valeur donnée, ou seulement exister avec `"*"`.
- La **période** n'est pas fixée dans l'hypothèse : chaque exécution regarde les `lookback_hours` précédentes (7 jours par défaut, un an au plus). Une exécution peut aussi donner `from` et `to`.
- `stack` : les champs à **empiler** (8 au plus). Valeurs possibles : `host`, `user`, `src_ip`, `dst_ip`, `dst_port`, `process`, `action`, `kind`, `outcome`, `source`, ou `attr:NOM`.
- `query.limit` borne les évènements montrés (100 par défaut, 10 000 au plus). L'empilement, lui, compte **tous** les évènements de la période, dans le budget de lecture de l'entrepôt (2 millions d'évènements examinés).
- Une hypothèse est de la **donnée**, jamais du code : rien n'y est exécuté ni interprété. Tous les champs sont vérifiés : identifiant, textes imprimables bornés (sans caractères de contrôle ni d'inversion du sens d'écriture), techniques ATT&CK, organisation, bornes.

## 2. L'empilement

Empiler un champ, c'est compter ses valeurs sur tous les évènements retenus. Le résultat donne, par champ :
- les valeurs **les plus rares** d'abord (`rarest`), puis les plus fréquentes (`common`), avec leur nombre, première et dernière réception ;
- le nombre de valeurs distinctes ;
- le nombre d'évènements sans ce champ.

En chasse, la rareté est le signal : un processus vu une seule fois, un compte utilisé depuis une seule adresse inhabituelle.

Le comptage est borné à 100 000 valeurs distinctes par champ. Au-delà, le résultat le signale (`overflow`) : la liste des plus rares peut alors être incomplète, et GHOST le dit plutôt que de le taire.

## 3. Le livre des hypothèses

- `DATA/blue-hunts/book.jsonl` est un **journal chaîné**, comme l'entrepôt : chaque ligne porte l'empreinte de la précédente. Il est vérifié à l'ouverture, et un livre modifié refuse le démarrage.
- Chaque enregistrement crée une **nouvelle version**, avec auteur et date. Une hypothèse n'est jamais effacée : la **retirer** ajoute une version marquée retirée, qui ne s'exécute plus. L'enregistrer à nouveau la remet en service.
- Une hypothèse reste attachée à son organisation : elle ne peut pas passer à une autre.
- 10 000 hypothèses au plus.

## 4. Journalisation

| Action | Registre | Ordre |
|---|---|---|
| Enregistrement, retrait | `blue.hunt.saved` (identifiant, version, organisation, empreinte, retrait, auteur) | journalisé **avant** l'écriture dans le livre ; sans registre, rien n'est enregistré |
| Exécution | `blue.hunt.run` (identifiant, version, organisation, période, nombres d'évènements retenus et montrés, lecture incomplète, analyste) | journalisée **avant** que le résultat soit montré ; sans registre, rien n'est montré |

Une chasse ne fait que lire l'historique. Elle ne modifie aucun système surveillé : le modèle d'autorisation n'est pas sollicité, mais chaque lecture est tracée.

## 5. Modèles

`ghostd blue hunt templates` propose des points de départ. L'analyste les copie, leur donne une organisation, puis les enregistre :

| Modèle | Hypothèse | Empilement | ATT&CK |
|---|---|---|---|
| `rare-processes` | programme lancé sur peu de postes | `process`, `host` | T1105, T1059 |
| `account-sources` | compte utilisé depuis une adresse inhabituelle | `src_ip`, `user` | T1078 |
| `rare-destination-ports` | connexions vers des ports rarement utilisés | `dst_port`, `dst_ip` | T1571, T1048 |
| `service-installs` | services installés hors des changements habituels | `attr:service`, `host` | T1543.003 |
| `audit-tampering` | journaux effacés ou audit désactivé : qui, où, et quoi juste avant | `host`, `user` | T1070, T1562 |
| `privileged-group-changes` | ajouts à des groupes privilégiés | `attr:group`, `user`, `host` | T1098 |

## 6. Commandes

```sh
./ghostd blue hunt templates
./ghostd blue hunt save -in hypothese.json -as analyste-1
./ghostd blue hunt list [-org acme] [-retired]
./ghostd blue hunt run -id rare-processes -as analyste-1 [-from 2026-11-01T00:00:00Z] [-to …]
./ghostd blue hunt retire -id rare-processes -as analyste-1
```

`blue hunt list` montre aussi la dernière exécution de chaque hypothèse depuis le démarrage (qui, quand, combien).

## 7. Limites et suite

- La dernière exécution est gardée en mémoire. L'historique complet des exécutions est au registre.
- Une exécution est lancée à la main. La planification périodique d'une hypothèse, et sa transformation en règle de détection quand elle s'avère utile, relèvent de l'amélioration continue (D7).
- Rattacher un résultat de chasse à un dossier d'investigation, avec sa chaîne de conservation, relève de D6.
- La requête d'une hypothèse est **validée à l'enregistrement** (mêmes règles qu'une requête de l'entrepôt), et le livre est **revalidé à l'ouverture** : une entrée invalide, ou qui ferait passer une hypothèse à une autre organisation, refuse le démarrage (le livre est chaîné, pas signé ; revue D16 passe 2).
- L'identité de l'analyste est déclarée (`-as`), comme pour toutes les opérations de `ghostd` (voir GHOSTD.md, « Limites »).

## 8. Tests

- `store` :
  - empilement sur plusieurs segments, au-delà de la limite d'une requête ;
  - ordre rare puis fréquent ; champs absents ; attributs ;
  - nouveaux critères (processus, port, attributs, présence) ;
  - borne de valeurs distinctes ; refus des champs inconnus.
- `hunt` :
  - modèle enregistré puis exécuté : le programme isolé ressort ;
  - organisation et période respectées ; période explicite ;
  - versions, retrait, réouverture ; livre modifié refusé ;
  - rien enregistré ni montré sans registre ;
  - validation de chaque champ ; tous les modèles valides ;
  - fuzzing `FuzzHypothesis`.
- `ctl` : enregistrement, exécution, journalisation, livre conservé après redémarrage, retrait.
- `ghostd` : `hunt save/run/list/templates` de bout en bout, erreurs d'usage.
