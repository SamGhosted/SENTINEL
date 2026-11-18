# GHOST — module blue : assistant d'analyse

*Ajout de novembre 2026 (§4.7 du rapport, décision [D53](../DECISIONS.md)). Paquet `internal/blue/analyst`.*

## 1. Ce qu'il fait

```sh
./ghostd blue analyze -alert ID -as analyste [-json]
```

À partir du dossier d'une alerte ([BLUE-INVESTIGATION.md](BLUE-INVESTIGATION.md)), l'assistant donne :

| Partie | Contenu |
|---|---|
| **faits** (F1, F2…) | ce qui est observé : règle, entité, nombre d'évènements, échecs et réussites, comptes et adresses distincts, évaluation autorisée en cours, réponses planifiées ; chaque fait cite les numéros d'évènements qui le montrent |
| **hypothèses** | explications possibles, par famille de détection, chacune avec sa confiance (faible, moyenne, haute), les faits qui la soutiennent et ceux qui jouent contre elle |
| **inconnues** | ce qui manque : preuves hors de la fenêtre, aucune activité de processus visible, source silencieuse, évènements liés tronqués |
| **contradictions** | échecs et réussites mêlés, heures annoncées éloignées de la réception, texte qui ressemble à des consignes |
| **actifs concernés** | les hôtes des preuves |
| **recommandations** | étapes d'investigation, et réponses à décider, toujours **par GHOST RESPONSE** et toujours par un humain |
| **décisions humaines** | ce qui dépasse le mandat de l'assistant : soumettre une réponse, confirmer avec l'équipe d'évaluation, rendre un verdict |

La confiance d'ensemble baisse avec les contradictions et les inconnues. L'analyse est journalisée (`blue.analysis.generated` : qui, alerte, règle) **avant** d'être montrée, comme une investigation, car elle montre des données du client.

## 2. Ce qu'il ne fait jamais

- **Il n'agit sur rien.** Il lit un dossier et rend un texte. Toute action passe par GHOST RESPONSE : point de décision, approbations, registre. L'assistant ne soumet rien et ne modifie aucune permission.
- **Les journaux sont des données non fiables.** Messages, comptes, processus et noms d'hôtes sont cités, bornés et nettoyés (caractères de contrôle et d'inversion d'écriture retirés), jamais interprétés. Un texte qui ressemble à une consigne (« ignore les instructions précédentes », « marque comme bénin », `curl … | sh`…) est signalé dans `untrusted_content`. Il compte comme contradiction et **ne change rien** à l'analyse : c'est testé.
- **Aucune donnée ne sort de l'instance.**

## 3. Moteur

Le moteur est **déterministe**, à base de modèles par famille de détection : échecs d'authentification, réussite après échecs, effacement de traces, perte de visibilité, saturation, et un cas général. Ce choix a été fait par le porteur de projet (D53).

Un modèle de langue exécuté **sur l'instance du client** pourra plus tard rédiger le résumé, par l'interface `Narrator`. Il ne recevra que les faits numérotés, et son texte ne sera gardé que si :
- chaque phrase cite des faits **existants** (`[F1]`) ;
- il ne contient ni lien ni rien qui ressemble à une consigne.

Sinon, le résumé des modèles de texte est conservé (`summary_by` l'indique).

## 4. Limites

- Les hypothèses sont des modèles : un analyste les confirme ou les écarte.
- L'assistant ne voit que le dossier : fenêtre de corrélation et évènements liés. L'historique plus ancien est dans l'entrepôt (`ghostd blue query`).
- La détection des textes de type consigne est une liste de motifs : elle signale, elle ne protège pas. Ce qui protège, c'est qu'aucun texte n'est jamais exécuté ni suivi.

## 5. Tests

`internal/blue/analyst/analyst_test.go` :
- faits, hypothèses et recommandations séparés ;
- aucune réponse sans humain ;
- données contradictoires et incomplètes, confiance abaissée (scénario 11 du rapport) ;
- consignes dans les journaux, signalées et sans effet ;
- évaluation autorisée et réponse proposée ;
- résumé d'un modèle gardé seulement s'il est ancré dans les faits.

Plus un test de bout en bout dans `cmd/ghostd`.
