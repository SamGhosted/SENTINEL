# Intégration d'outils reconnus : Trivy, OWASP ZAP, Nuclei (volet 3)

Branche : `claude/ghost-volet3-integrations`. Code nouveau uniquement, l'existant n'est pas modifié.

## Principe

GHOST ne réécrit pas ces outils. L'équipe d'audit les exécute **dans le cadre du mandat signé**, puis GHOST importe leurs rapports :

1. l'import est **journalisé avant** la lecture du rapport (registre signé ; si le journal refuse, rien n'est importé) ;
2. chaque résultat est confronté au **périmètre du mandat** : tout ce qui est hors périmètre est **rejeté et compté**, jamais importé ;
3. les résultats deviennent des constats GHOST communs (gravité, confiance, preuve = empreinte SHA-256 du rapport d'origine), utilisables par `ghostd cabinet build` ;
4. un **secret** trouvé par Trivy n'est jamais conservé : seuls la règle, le fichier et la ligne sont gardés.

| Outil | Usage | Gravité | Confiance |
|---|---|---|---|
| Trivy | dépendances, images de conteneurs, fichiers d'infrastructure, secrets dans le code | CRITICAL/HIGH → élevée, MEDIUM, LOW, autres → info | probable (version), confirmée (configuration) |
| OWASP ZAP | applications web | riskcode 3/2/1/0 | confidence 1 → théorique, 2 → probable, 3-4 → confirmée ; 0 (faux positif selon ZAP) ignoré |
| Nuclei | faiblesses connues à partir de modèles | critical/high → élevée, medium, low, info | probable |

## Exécuter les outils (côté équipe d'audit)

Uniquement sur les cibles du mandat, pendant les créneaux autorisés.

- **Trivy** (aucun trafic vers le client, analyse de fichiers ou d'images fournis) :
  `trivy image --format json -o trivy.json IMAGE` ou `trivy fs --scanners vuln,misconfig,secret --format json -o trivy.json DOSSIER`
- **ZAP** : préférer le mode *baseline* (analyse passive) ; rapport JSON « traditional-json ». Le mode actif ne s'utilise que si le mandat l'autorise explicitement et avec l'approbation correspondante (voir volet 4).
- **Nuclei** : sortie `-jsonl`. Exclure les modèles marqués comme intrusifs ou de type déni de service, limiter le débit, et fournir la liste exacte des cibles du mandat.

## Importer

```
ghost-toolimport -tool zap -in zap.json -mandate MND-2026-014 -operator "A. Martin" \
    -hosts app.client.fr,*.api.client.fr -observed-at 2026-11-20T10:00:00Z \
    -out zap-set.json -remedies zap-remedies.json -data /var/lib/ghost
ghost-toolimport -tool trivy -in trivy.json -mandate MND-2026-014 -operator "A. Martin" \
    -artifacts "registry.client.fr/app:*" -out trivy-set.json
```

Puis : `ghostd cabinet build ... -sets conf-set.json,org-set.json,zap-set.json,trivy-set.json`.

Le journal se vérifie avec `ghost-verify` (répertoire `toolimport-ledger`).

## Pour l'intégration (à faire par toi)

1. **ghostd** : si tu préfères une sous-commande plutôt que le binaire séparé, ajouter `"toolimport"` dans `cmd/ghostd/cli.go` et y appeler la logique de `cmd/ghost-toolimport/main.go` (fonction `doImport`, à déplacer).
2. **Rapport cabinet** (`internal/cabinet`) :
   - ajouter dans `engFR` (render.go) : `"trivy": "Analyse des composants logiciels (Trivy)"`, `"zap": "Analyse d'application web (OWASP ZAP)"`, `"nuclei": "Recherche de faiblesses connues (Nuclei)"` ;
   - pour reprendre les recommandations des outils, ajouter une option `Remedies map[string]string` à `cabinet.Input` et l'utiliser dans `describe` avant `report.Remediation` (fichiers `-remedies`).
3. **Exécution par GHOST lui-même** (étape ultérieure) : déclarer les techniques dans `internal/catalog/builtin.go`, les politiques Cedar, et un moteur dans `internal/modules/red`. **Obstacle** : ZAP et Nuclei ouvrent leurs propres connexions alors que la règle de GHOST est que tout trafic passe par le contrôleur de sortie. Solution à étudier : les faire passer par un proxy tenu par GHOST qui applique le jeton d'exécution. D'ici là, exécution par l'équipe et import.
4. **Mandat** : aujourd'hui le périmètre est passé en paramètres (`-hosts`, `-artifacts`). À terme, le lire directement dans le mandat signé (`model.Mandate.AssetIDs` / `Exclusions`) pour éviter toute recopie.

## Limites

- Formats testés sur des exemples conformes à la documentation des outils, pas sur des sorties réelles dans cet environnement (outils non installés) : valider avec un premier rapport réel.
- La confiance « probable » de Trivy repose sur la version déclarée du paquet, pas sur une démonstration.
