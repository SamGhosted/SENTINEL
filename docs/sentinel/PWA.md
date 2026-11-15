# SENTINEL – Application web progressive (PWA) et accessibilité

> Code : `sentinel/pwa` (HTML, CSS, JavaScript sans dépendance ni étape de compilation). Architecture : §7.7, §12 (« application web progressive pour les fonctions hors maillé »). Décision : D37.

## Fonctions

- **Numéros d'urgence** du paquet pays en gros boutons d'appel (`tel:`), données contrôlées avant de construire un lien.
- **Mode urgence** : fond noir, jaune et blanc (contraste ≥ 15:1), texte agrandi de 25 %, fonctions vitales seulement (les sections secondaires sont masquées), état mémorisé.
- **Kit d'urgence** : liste à cocher, enregistrée seulement sur l'appareil.
- **EYE (vue simple)** : événements avec nature (officiel, estimation, non vérifié), source et ancienneté.
- **Alertes : refus par défaut.** Un navigateur ne dispose pas aujourd'hui de ML-DSA pour vérifier la chaîne de confiance complète des alertes : la PWA **n'affiche aucune alerte comme officielle** et renvoie vers l'application mobile et les canaux officiels. Elle pourra les afficher quand la vérification locale complète sera disponible dans le navigateur (cœur Rust compilé en WebAssembly, à étudier).
- Hors connexion (service worker, cache de l'application), aucune ressource tierce, politique de sécurité du contenu stricte (`default-src 'self'`).
- Langues : français, anglais, **arabe (de droite à gauche)**.

## Accessibilité (objectif WCAG 2.2 AA)

| Critère | Mise en œuvre | Vérifié par le test |
|---|---|---|
| 1.4.3 Contraste | jetons de couleur choisis ≥ 4,5:1, mode sombre et mode urgence | oui (calcul de luminance relative) |
| 2.5.8 Taille des cibles | 48 px minimum (exigence : 24 px) | oui |
| 2.4.7 / 2.4.11 Focus visible | contour épais de couleur distincte | non (visuel) |
| 2.4.1 Contourner des blocs | lien « Aller au contenu » en premier | oui |
| 1.4.10 Redistribution | lisible à 320 px de large sans défilement horizontal | oui |
| 4.1.2 Nom, rôle, valeur | libellés, `aria-pressed`, `aria-label` sur les boutons d'appel | oui (noms non vides) |
| 3.1.1 / 3.1.2 Langue | `lang` et `dir` mis à jour | oui |
| 2.3.3 Animations | `prefers-reduced-motion` respecté | non |

Test automatisé (Playwright, préinstallé dans l'environnement de développement et installé en CI) :

```bash
node sentinel/pwa/tests/a11y.mjs
```

Le test automatique ne remplace pas un **audit d'accessibilité** avec des utilisateurs et des lecteurs d'écran (hors code). La lecture audio hors ligne (synthèse vocale) relève des applications natives.

## Vue globe d'EYE

`eye.html` affiche un globe hors ligne avec les événements autour d'un point, leur confiance et leur fraîcheur. Elle respecte la même CSP et les mêmes exigences d'accessibilité que la page principale. Description et tests : [MODULES.md](MODULES.md#vue-avancée-deye-globe). Tests :

```bash
node --test sentinel/pwa/tests/eye-core.test.mjs
```

```bash
node sentinel/pwa/tests/eye.mjs
```
