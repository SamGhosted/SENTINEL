# GHOST — rapports PDF, vue Direction et tendances (évolution E11)

*Un dirigeant veut une page claire et son évolution, un auditeur un document scellé qu'il peut transmettre. E11 ajoute l'export PDF des rapports, une vue Direction et l'historique des évaluations.*

Code :
- `ghost/internal/pdf` : générateur PDF en Go pur ;
- `ghost/internal/trends` : historique et comparaisons ;
- `ghost/internal/console/direction.go` : vue Direction, rapports PDF, rapport mensuel.

## 1. PDF

- **Générateur maison, limité à la mise en page** (PDF 1.4, polices Helvetica standard, encodage WinAnsi pour les accents et l'euro). Il n'y a aucune dépendance, ni GPL ni navigateur externe, et aucune cryptographie dans le générateur.
- Il gère titres, paragraphes coupés à la largeur, listes, tableaux, chiffres clés, courbes, pages A4 numérotées et pied de page.
- La sortie est **déterministe** : le même contenu à la même date donne les mêmes octets.
- Le texte des constats est protégé : un caractère hors WinAnsi devient « ? », les parenthèses et barres obliques sont échappées. Rien ne peut casser la structure du document (fuzzing `FuzzText`). Taille bornée : 500 pages au plus, 20 000 caractères par bloc.
- **Quatre rapports** : `POST /api/report/pdf` avec `{"Kind": "direction" | "audit" | "nis2" | "governance"}` (rôle analyste, journalisé).
  - `direction` : chiffres clés, courbe sur 12 mois, cinq risques principaux, avancement ;
  - `audit` : constats avec référence, cible, gravité et correction, configuration des machines, limites ;
  - `nis2` : mesures de l'article 21 et registre des incidents avec leurs échéances ;
  - `governance` : déclaration d'applicabilité et extrait de la PSSI.
- **Scellé** comme les rapports HTML : un fichier `.seal.json` (Ed25519, clé de la console) à côté du PDF, et un jeton d'horodatage RFC 3161 (`.tsr`) quand une autorité est configurée (`ghost-console -tsa`). Vérification : `ghostd cabinet verify`.
- Téléchargement : `GET /api/report/pdf/{nom}`. Le nom est vérifié : pas de chemin.

## 2. Vue Direction

`GET /api/direction` donne :
- le score global et le niveau de risque ;
- l'**évolution sur 12 mois** (un point par mois, vide sans évaluation) ;
- les **cinq risques principaux en langage simple** ;
- l'**avancement des corrections** sur 30 jours (constats corrigés, nouveaux, persistants) ;
- la **conformité NIS2 en pourcentage** : mesure couverte = 100 %, partielle = 50 %, sur les mesures évaluées.

L'onglet de l'application principale (`internal/console/web`) reste à ajouter par le chantier qui la modifie. L'API est prête.

## 3. Tendances

- **Chaque évaluation est conservée** : la console enregistre un instantané par jour (le dernier de la journée l'emporte), toutes les heures et à chaque ouverture de la vue Direction. Il contient le score global, un score par machine, un score par domaine (part des contrôles réussis) et les constats présents. Au plus 400 jours sont gardés.
- **Courbes** : `GET /api/trends`, avec `host=…` ou `domain=…` pour une machine ou un domaine.
- **Comparaison entre deux dates** : `GET /api/trends?from=AAAA-MM-JJ&to=AAAA-MM-JJ` donne les constats nouveaux, corrigés et persistants, les plus graves d'abord, avec les deux scores.

## 4. Rapport mensuel

Le premier jour de chaque mois, la console construit et scelle le rapport `direction`, puis prévient par les canaux E9 (`GHOST_BLUE_NOTIFY_*`) qu'il est prêt, avec un résumé : score, conformité NIS2, corrections. Le message ne joint pas le PDF : il se consulte dans la console. Le rapport n'est fait qu'une fois par mois, et chaque génération est journalisée. Pour le désactiver : `GHOST_MONTHLY_REPORT=off`.

## 5. Vérifications

Tests :
- générateur : structure et table de références vérifiées objet par objet, accents, échappements, euro, pied de page, déterminisme, coupure des mots trop longs, pagination, bornes, fuzzing ;
- tendances : courbes globale, par machine et par domaine, mois sans données, comparaison, bornes, nom de jour protégé ;
- console : vue Direction (12 mois, cinq risques en langage simple), comparaison, les quatre PDF générés, téléchargés et **leur sceau vérifié**, type et nom de fichier invalides refusés, rapport mensuel une seule fois.

**Non vérifié** : l'ouverture des PDF dans divers lecteurs (Acrobat, navigateurs). La structure est vérifiée par les tests, l'affichage ne l'est pas ici, faute d'interface graphique. Le critère de fin d'E11 (« la courbe de score de `lnx` montre l'évolution de 16 à 77/100 ») dépend des évaluations du laboratoire.
