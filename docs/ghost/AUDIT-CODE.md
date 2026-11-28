# Audit de code source (E24)

GHOST relit le code d'une application pour y chercher des faiblesses. Le code est **lu, jamais compilé ni exécuté**. Aucun outil sous licence GPL ou LGPL n'est intégré : tout est écrit en Go (bibliothèque standard, `go/ast`). Les résultats d'outils lancés par le client s'importent au format SARIF.

## Entrées

- Un répertoire, par exemple un dépôt Git cloné en lecture seule avec le jeton du coffre (E2).
- Ou une archive `.zip`, `.tar` ou `.tar.gz`, extraite dans un répertoire temporaire. L'extraction refuse les entrées qui sortent du répertoire, les liens et les fichiers spéciaux, et elle borne les tailles.

## Analyses

| Domaine | Langages | Exemples de contrôles |
|---|---|---|
| Injections SQL, commandes, code | Go (arbre syntaxique), Python, JavaScript et TypeScript, PHP, Java, C# | requête concaténée, `sh -c` avec une variable, `eval`, `os.system`, `include($_GET…)` |
| XSS | tous | `innerHTML`, `res.send` d'une entrée, `echo $_GET` sans échappement, `template.HTML`, `Html.Raw` |
| Désérialisation | tous | `pickle.loads`, `yaml.load`, `unserialize`, `ObjectInputStream`, `BinaryFormatter` |
| Chemins, redirections, SSRF | tous | `open(request.args…)`, `http.Redirect` vers une entrée, `requests.get(url_client)` |
| Contrôles d'accès | JS, Python, Java, C# | JWT lu sans vérification, mode débogage, CORS ouvert, CSRF désactivé |
| Cryptographie | tous | MD5 et SHA-1, DES, RC4, ECB, IV fixe, aléa non cryptographique pour un jeton, vérification TLS désactivée |
| Secrets | tous les fichiers, et l'**historique Git** | clés privées, clés AWS, jetons GitHub, GitLab, Slack, Stripe et Google, JWT, mots de passe dans une URL, affectations de secrets (filtrées par entropie) |
| Dépendances | go.mod, package-lock.json, requirements.txt, poetry.lock, Pipfile.lock, composer.lock, pom.xml, .csproj | inventaire CycloneDX 1.5, rapprochement avec les archives OSV (celles que tient le programme de mise à jour, E21) |
| Socle | Dockerfile, manifestes Kubernetes | image `latest`, root, `curl | sh`, secret dans `ENV`, conteneur privilégié, `hostNetwork`, `hostPath` |

Le suivi des entrées utilisateur va de la source au point d'usage :
- en Go, il couvre une fonction, y compris les variables affectées ;
- dans les autres langages, il couvre un fichier, sur un niveau d'affectation.

Le chemin trouvé figure dans le constat. Les secrets sont masqués dans tous les extraits : seuls les deux premiers caractères restent, suivis de `***`.

L'historique Git est lu avec `git log -p --all`, un programme externe déclaré. La configuration du dépôt ne peut lancer aucune commande : hooks, diff externe, conversion de texte, pager et fsmonitor sont désactivés, et les configurations système et utilisateur ne sont pas lues. Un secret retiré depuis reste signalé, car il doit être révoqué.

## Utilisation

```
ghostd codeaudit -dir ./app -operator alice -history -osv /var/lib/ghost/bases/osv
ghostd codeaudit -archive app.zip -operator alice -format json -out app-code.json
ghostd codeaudit -dir ./app -operator alice -format cyclonedx -out app.cdx.json
ghostd codeaudit -dir ./app -operator alice -sarif semgrep.sarif -format findings -out f.json
ghostd codeaudit review -reviews revues.json -id 8c411360e746321c -status false-positive -note "pod de test" -operator alice
```

- L'audit et chaque décision de revue sont inscrits au registre signé (le journal des audits locaux) avant d'avoir lieu. Si le journal est indisponible, rien n'est lu ni enregistré.
- Un faux positif et un risque accepté exigent une justification.
- Un constat jugé « faux positif » ou « risque accepté » reste dans le rapport mais sort des constats du rapport d'audit. Un constat « confirmé » passe en certitude « confirmée ».

## Revue dans la console

`POST /api/code` dépose un rapport (`-format json`). `GET /api/code` présente chaque constat avec :
- l'extrait ;
- le chemin d'exécution ;
- la correction proposée ;
- le statut de l'auditeur.

`POST /api/code/review` enregistre la décision de l'auditeur : confirmé, faux positif ou risque accepté. Elle est réservée aux analystes et journalisée avant l'écriture. Les constats retenus alimentent le rapport (`sets/code-<cible>.json`).

## Mesure des faux positifs

Le corpus `internal/codeaudit/testdata/corpus` contient du code faible dans chaque langage, avec la liste des faiblesses connues (`expected.json`), et sa version corrigée (`safe.*`).

| Mesure | Valeur |
|---|---|
| Faiblesses connues | 55 |
| Trouvées | 55 (rappel 100 %) |
| Constats émis (hors dépendances) | 56 |
| Faux positifs | 0 (0 %) |
| Constats sur le code corrigé | 0 |

Le test `TestCorpusMeasured` vérifie à chaque exécution que rien n'est manqué et que le taux de faux positifs reste sous 10 %. Le corpus est écrit pour les règles : ce taux ne prédit pas celui d'une application réelle.

## Ce qui reste (laboratoire et réseau)

- Mesure sur Juice Shop et DVWA, comme le demande le critère de fin : il faut télécharger leur code, ce que le bac à sable ne permet pas (pas d'accès Internet). La commande est prête : `ghostd codeaudit -archive juice-shop.zip -operator … -format json`. Le taux mesuré sera ajouté à ce document.
- Le suivi des entrées entre fonctions et entre fichiers (analyse interprocédurale) n'est pas fait.
- yarn.lock et Gemfile.lock ne sont pas lus.
- La console a son API de revue ; la page web dédiée reste à faire (`internal/console/web` est en cours ailleurs).
