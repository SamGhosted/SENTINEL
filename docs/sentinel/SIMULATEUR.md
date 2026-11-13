# SENTINEL – Simulateur du réseau maillé

> Code : `sentinel/crates/sentinel-sim`. Décision : D10, D32. Architecture : §10.1.

## 1. Ce qui est simulé

Le simulateur remplace la radio par un **transport virtuel** et fait tourner la **vraie** logique maillée (`sentinel-mesh`), de **vraies** alertes signées (`sentinel-alert`, chaîne racine → émetteur) et un **vrai** chiffrement authentifié des messages (ChaCha20-Poly1305 lié à l'identifiant du colis). Toutes les clés sont générées à l'exécution.

| Aspect | Modèle |
|---|---|
| Radio | portée fixe (40 m par défaut, ordre de grandeur Bluetooth LE), perte de trames (10 %), débit par téléphone (50 Ko/s) |
| Déplacements | 70 % des téléphones marchent (0,5–1,5 m/s, points de passage aléatoires), les autres sont immobiles |
| Pannes | un téléphone s'éteint (5 % de chances par heure) et revient au bout de 10 minutes |
| Batterie | 15 % des téléphones sous le seuil : ils ne relaient que les alertes et SOS |
| Trafic | messages familiaux entre téléphones au hasard, SOS signés, alertes officielles signées |
| Acteurs non autorisés | fausses alertes (signées par une clé non certifiée), modification de tout ce qu'ils relaient, inondation (trames invalides + colis bidon), rejeu de trames enregistrées, « trous noirs » (acceptent et accusent réception, mais ne relaient rien) |

## 2. Mesures

Taux de livraison, délai (moyenne, médiane, 95e centile), **nombre de copies en circulation** (pic moyen de téléphones détenant un même message), couverture des SOS et des alertes, octets émis, et indicateurs de résistance qui **doivent rester à zéro** : fausses alertes acceptées, contenus modifiés acceptés, rejeux acceptés, téléphones honnêtes mis en quarantaine.

## 3. Utilisation

```bash
cargo run --release -p sentinel-sim -- --preset adversarial
```

Scénarios : `baseline`, `adversarial`, `dense-city`, `sparse-rural`. Paramètres : `--nodes`, `--duration`, `--seed`, `--range`, `--loss`, `--messages`, `--copies`, `--width`, `--fake-alert`, `--tamper`, `--flood`, `--replay`, `--blackhole`. Sortie JSON. Une même graine donne le même résultat.

## 4. Résultats (13 novembre 2026, 1 h simulée sauf rural 4 h)

| Téléphones | Livraison | Délai médian / 95 % | Copies (pic) | SOS | Alertes | Fausses alertes acceptées | Modifiés / rejeux acceptés | Honnêtes en quarantaine | Quarantaines | Octets |
|---|---|---|---|---|---|---|---|---|---|---|
| 200 (référence, 1,5 km²) | 44 % | 1 041 s / 2 578 s | 8,3 | 88 % | 95 % | 0 | 0/0 | 0 | 0 | 10,6 Mo |
| 200 + 35 acteurs non autorisés | 42 % | 1 174 s / 2 991 s | 9,3 | 86 % | 88 % | 0 | 0/0 | 0 | 321 | 225 Mo |
| 500 (ville dense, 1 km²) | 58 % | 786 s / 2 178 s | 6,5 | 100 % | 100 % | 0 | 0/0 | 0 | 0 | 77 Mo |
| 150 (rural, 16 km², 4 h) | 25 % | 5 387 s / 11 876 s | 7,8 | 10 % | 87 % | 0 | 0/0 | 0 | 0 | 5,8 Mo |
| 500 + 70 acteurs non autorisés | 62 % | 679 s / 2 409 s | 7,1 | 100 % | 100 % | 0 | 0/0 | 0 | 3 134 | 4,8 Go |

Lecture :

- **Résistance** : dans tous les scénarios, aucune fausse alerte, aucun contenu modifié et aucun rejeu n'a été accepté, et aucun téléphone honnête n'a été mis en quarantaine. Les inondations sont contenues par la quarantaine locale, mais elles **consomment beaucoup de débit** (225 Mo et 4,8 Go émis) : c'est le coût principal d'une attaque, à surveiller sur batterie réelle.
- **Livraison** : avec une densité faible (moins d'un voisin en moyenne), la livraison dépend des déplacements : 44 % en une heure, ~70 % en deux heures. Les messages envoyés tard dans la simulation ont peu de temps pour arriver.
- **Copies** : le *spray and wait* borne les copies (~7 à 9 téléphones par message, pour 16 copies initiales).
- **Rural** : les SOS (durée de vie 1 h dans le simulateur) ne couvrent que 10 % des téléphones ; en zone peu dense, il faudra une durée de vie plus longue et l'option LoRa.

Balayage du nombre de copies (200 téléphones, 2 h, 3 graines) : 4 copies → ~40 % livrés ; 8 → ~59 % ; **16 → ~71 %** ; 32 → ~82 %, pour +8 % d'octets entre 8 et 16. D'où le choix de 16 copies par défaut (D32).

## 5. Limites

Modèle radio simplifié (disque, perte uniforme, pas d'interférences ni d'obstacles), pas de modèle d'arrière-plan iOS, débit constant. Les chiffres orientent la conception ; **ils ne remplacent pas les mesures sur vrais téléphones** (portée, arrière-plan, batterie), hors de portée de ce dépôt.
