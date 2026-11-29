# GHOST Blue — bloquer une adresse au bord du site (WAF, Cloudflare, Nginx)

Audit du 22 novembre 2026, AUD-04. Jusqu'ici, GHOST ne savait bloquer qu'à travers une « API d'application » que le client devait écrire lui-même. Le **pont d'application `ghost-enforce`** fait ce travail : installé chez le client, il reçoit les ordres de blocage de GHOST et les applique sur une protection que le site a déjà.

## 1. Principe

```
GHOST (réponse address-block, approuvée L5 ou automatique selon le playbook)
  → exécuteur "api" → contrôleur de sortie → HTTPS + jeton
  → ghost-enforce (chez le client, actif du mandat)
      → Cloudflare : règle d'accès IP « block » de la zone
      → Nginx : fichier « deny ADRESSE; » inclus dans la configuration, puis rechargement
      → ModSecurity / Coraza : fichier d'adresses lu par @ipMatchFromFile
```

- **Uniquement `address-block`.** Les autres actions (isoler un poste, désactiver un compte) sont refusées (422), jamais devinées.
- **Échéance tenue par le pont.** Chaque blocage est levé à son terme par le pont lui-même, même si GHOST est arrêté. L'état est gardé dans un fichier, donc conservé au redémarrage. Si cet état ne peut pas être enregistré, le blocage est aussitôt levé (*fail closed*).
- **Adresses protégées** (`GHOST_ENFORCE_PROTECTED`) : vos bureaux, votre supervision, les rappels de votre prestataire de paiement ne sont jamais bloqués. Les adresses privées non plus.
- **Pas d'empilement** : une adresse déjà bloquée voit son échéance prolongée.
- **TLS obligatoire**, jeton comparé en temps constant ; aucun secret dans les journaux.

## 2. Installation

```sh
make -C ghost build            # bin/ghost-enforce
```

Variables (fichier d'environnement en `0600`, jamais dans Git) : voir l'en-tête de `ghost/cmd/ghost-enforce/main.go`.

| Cible | Configuration |
|---|---|
| Cloudflare | `GHOST_ENFORCE_BACKEND=cloudflare`, `GHOST_ENFORCE_CF_ZONE` (identifiant de zone), `GHOST_ENFORCE_CF_TOKEN` (jeton API limité à *Zone → Firewall Services → Edit* sur cette zone) |
| nftables (pare-feu du noyau Linux de la machine du pont) | `GHOST_ENFORCE_BACKEND=nftables`, `GHOST_ENFORCE_NFT_TABLE` (facultatif, `ghost_enforce` par défaut) ; droit `CAP_NET_ADMIN`. GHOST n'écrit que dans sa propre table (deux ensembles par intervalles, IPv4 et IPv6, et une règle de refus en entrée et en transit) ; chaque blocage et chaque levée sont relus dans le noyau avant d'être confirmés (C3) |
| Nginx | `GHOST_ENFORCE_BACKEND=nginx`, `GHOST_ENFORCE_DENYLIST=/etc/nginx/ghost-deny.conf`, `GHOST_ENFORCE_RELOAD="/usr/sbin/nginx -s reload"` ; dans le bloc `server` : `include /etc/nginx/ghost-deny.conf;` |
| ModSecurity / Coraza | `GHOST_ENFORCE_BACKEND=plain`, `GHOST_ENFORCE_DENYLIST=/etc/modsecurity/ghost-deny.txt` ; règle : `SecRule REMOTE_ADDR "@ipMatchFromFile /etc/modsecurity/ghost-deny.txt" "id:900100,phase:1,deny,status:403,log,msg:'GHOST'"` ; rechargement selon votre serveur |

Côté GHOST (`world.json`, `blue.response`) : exécuteur `api`, point d'application = l'actif qui porte `ghost-enforce`, URL `https://<actif>:8443/ghost/v1`. Le jeton `GHOST_BLUE_ENFORCE_TOKEN_ADDRESS_BLOCK` doit être identique à `GHOST_ENFORCE_TOKEN`. Voir [BLUE-REPONSE-AVANCEE.md](BLUE-REPONSE-AVANCEE.md).

## 3. Tests

- `internal/enforce/enforce_test.go` : jeton, blocage dans la liste Nginx, refus (adresse protégée, privée, durée excessive, autre action), conservation au redémarrage et levée à l'échéance, levée sur demande ; Cloudflare contre un serveur simulé.
- `internal/blue/respond/bridge_test.go` : **de bout en bout**, l'exécuteur `api` de GHOST pilote le pont : l'adresse entre dans la liste, puis en sort à la levée.

## 4. Limites

- **Essai réel du 28 novembre 2026** : ghostd (exécuteur `api`) → ghost-enforce (TLS, jeton) → Nginx 1.24. Après les deux approbations signées, l'adresse entre dans la liste de refus et Nginx est rechargé : 403 pour elle, 200 pour les autres ; après la levée approuvée, elle en sort. L'essai a révélé qu'un blocage gelait son mandat (jeton sans débit déclaré), corrigé.
- **Pas de pilote direct pour un pare-feu réseau** (nftables, pfSense, Fortigate, MikroTik) : le pont ne sait écrire que pour Cloudflare, Nginx ou un fichier d'adresses. Pour un pare-feu, il faut aujourd'hui une commande de rechargement qui lit ce fichier.

- Les appels réels à l'API Cloudflare n'ont **pas** été faits (pas de compte dans l'environnement de l'audit) ; le format suit la documentation publique des *IP Access Rules*. À valider sur une zone de test.
- Le rechargement de Nginx est une commande fixée par l'administrateur. Si elle échoue, le blocage est refusé et l'état n'est pas modifié.
