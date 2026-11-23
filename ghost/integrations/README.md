# Extensions CMS pour GHOST Blue

| Dossier | Plateforme | État |
|---|---|---|
| `wordpress/ghost-monitor/` | WordPress 6+ et WooCommerce | exécuté avec des fonctions WordPress simulées (`wordpress/test/harness.php`) ; ses événements sont relus par GHOST (`internal/blue/connect/wordpress_test.go`) |
| `prestashop/ghostmonitor/` | PrestaShop 1.7.7 et 8.x | vérifié par `php -l` seulement : **à essayer sur une boutique de test** |

Les deux écrivent un fichier local d'événements (format `edr` de GHOST), sans rien envoyer sur le réseau et sans stocker de mot de passe. Installation et règles : [docs/ghost/BLUE-WEB.md](../../docs/ghost/BLUE-WEB.md).

Installation WordPress : copier `wordpress/ghost-monitor/` dans `wp-content/plugins/`, l'activer, puis définir dans `wp-config.php` : `define('GHOST_MONITOR_LOG', '/var/log/ghost/wordpress.jsonl');` (fichier hors de la racine web, lisible par le transitaire ou par GHOST).
