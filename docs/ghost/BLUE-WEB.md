# GHOST Blue — surveiller un site web ou une boutique en ligne

Objet : permettre à un commerçant de faire surveiller son site **sans modifier le site**. GHOST lit ce que le serveur web écrit déjà (son journal d'accès) et vérifie régulièrement, de l'extérieur, que le site répond et que son certificat est valable. Audit du 22 novembre 2026, AUD-04.

## 1. Deux sources, aucune modification du site

| Source | Ce qu'elle apporte | Configuration |
|---|---|---|
| **Journal d'accès** (format `webaccess`) | chaque requête : adresse, page, code de réponse, navigateur. Les requêtes qui ressemblent à une recherche de faille reçoivent une classe (`web_class`) | `GHOST_BLUE_FILES=source=boutique,format=webaccess,host=boutique.exemple,path=/var/log/nginx/access.log` |
| **Sonde** (`GHOST_BLUE_PROBES`) | toutes les N secondes (30 à 3 600, défaut 60) : le site répond-il, en combien de temps, avec quel code ; le certificat est-il valable et dans combien de jours expire-t-il | `GHOST_BLUE_PROBES=source=boutique-sonde,url=https://boutique.exemple/,host=boutique.exemple,every=60` |

Chaque source doit être **déclarée** dans `world.json` (`blue.sources`), rattachée à une organisation et à un mandat, comme toutes les sources du module blue. L'hôte (`host`) doit être un actif du mandat.

Le format `webaccess` est le format « combined » écrit par défaut par **Nginx** et **Apache httpd** (le format « common », plus court, est aussi lu). La chaîne de requête (`?…`) n'est **pas conservée** : elle peut contenir des données personnelles ; seule sa classe l'est.

La sonde ne lit jamais le contenu des pages (64 Kio au plus sont lus puis jetés), ne suit pas les redirections (elle les rapporte) et n'envoie aucun identifiant.

## 2. Règles de détection

| Règle | Gravité | Déclenchement |
|---|---|---|
| `web.attack-requests.source` | élevée | 5 requêtes de la même adresse en 10 min portant des motifs d'attaque : traversée de répertoires (`../`, `/etc/passwd`, variantes encodées), injection SQL (`UNION SELECT`, `' OR '1'='1`…), insertion de script (`<script`, `onerror=`) |
| `web.scanner.source` | moyenne | 10 requêtes en 10 min d'un outil d'analyse connu (`sqlmap`, `nikto`, `nuclei`, `wpscan`…) ou visant des fichiers sensibles (`.env`, `.git/`, sauvegardes `.sql`, `phpinfo.php`) |
| `web.admin-login.source` | moyenne | 15 envois (POST) en 5 min vers une page de connexion d'administration (WordPress `wp-login.php` et `xmlrpc.php`, Joomla `administrator`, PrestaShop `AdminLogin`, OpenCart, `/admin`) |
| `web.server-errors-spike.host` | moyenne | pic inhabituel d'erreurs serveur 5xx par rapport aux 24 h apprises |
| `web.site-down.host` | élevée | 3 vérifications échouées en 10 min (injoignable, délai dépassé, erreur 5xx, certificat refusé) |
| `web.certificate.host` | moyenne | certificat expiré, invalide ou expirant dans moins de 30 jours (au plus une alerte par jour) |

Chaque alerte est expliquée en langage clair dans les notifications (voir [BLUE-EXPLOITATION.md](BLUE-EXPLOITATION.md) §1). Ces règles signalent des **tentatives** : une alerte ne prouve pas que le site a une faille. La réponse du serveur (code 200 ou 404) aide à juger.

## 3. Plateformes : ce qui est réellement accessible

| Plateforme | Journal d'accès | Sonde | Remarque |
|---|---|---|---|
| Serveur propre ou VPS (Nginx, Apache) | **oui**, fichier local ou transitaire syslog | oui | cas le plus complet |
| WordPress / WooCommerce, PrestaShop, Joomla hébergés | oui si l'hébergeur donne accès aux journaux (SFTP, panneau cPanel / Plesk, export) ; sinon par un transitaire | oui | les pages d'administration de ces CMS sont reconnues par `web.admin-login.source` |
| Hébergement mutualisé sans accès aux journaux | non | **oui** | disponibilité et certificat seulement |
| Shopify et autres SaaS fermés | **non** : la plateforme ne fournit pas les journaux du serveur | **oui** | surveillance de l'extérieur seulement |
| Derrière Cloudflare | les journaux Cloudflare (Logpush, offres payantes) ne sont **pas encore** lus ; le journal du serveur d'origine ne voit que les adresses de Cloudflare sauf configuration `real_ip` | oui | à faire : format Cloudflare |

## 4. Limites

- Pas de blocage automatique : GHOST détecte et explique. Le blocage passe par les réponses du module blue (exécuteur `api`) vers un pare-feu, un WAF ou l'hébergeur du client ([BLUE-REPONSE-AVANCEE.md](BLUE-REPONSE-AVANCEE.md)) ; aucun connecteur natif vers un WAF du marché n'existe encore.
- Pas de contrôle d'intégrité des pages (détection d'un script de vol de cartes injecté dans la page de paiement) : à faire.
- Pas d'extension WordPress ou PrestaShop dédiée.
- Les motifs d'attaque sont des expressions fixes, testées (`weblog_test.go`) ; une attaque encodée autrement peut passer.

## 5. Tests

- `internal/blue/connect/weblog_test.go` : lecture des lignes et classes (traversée, injection, script, fichiers sensibles, outil d'analyse, connexion d'administration, IPv6, format common).
- `internal/blue/connect/probe_test.go` : site disponible, certificat non reconnu, erreurs 5xx, site injoignable, configurations refusées.
- `internal/ctl/blue_connect_test.go`, `TestBlueWebShopAccessLog` : de bout en bout, un journal de boutique lu par le suivi de fichier déclenche `web.attack-requests.source` pour l'adresse fautive et aucune alerte pour un visiteur ordinaire.
