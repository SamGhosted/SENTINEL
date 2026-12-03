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
| OPNsense | `GHOST_ENFORCE_BACKEND=opnsense`, `GHOST_ENFORCE_FW_URL=https://opnsense.client`, `GHOST_ENFORCE_FW_LIST=GHOST_BLOCK`, `GHOST_ENFORCE_OPNSENSE_KEY` et `_SECRET` (clé d'API d'un utilisateur limité aux droits *Firewall: Alias: Edit* et *Firewall: Alias Util*). Sur l'OPNsense, une fois : un alias `GHOST_BLOCK` de type *External (advanced)* et une règle qui bloque cet alias en source. GHOST ajoute et retire des entrées (`alias_util`), effectives tout de suite |
| pfSense | `GHOST_ENFORCE_BACKEND=pfsense`, `GHOST_ENFORCE_FW_URL`, `GHOST_ENFORCE_FW_LIST`, `GHOST_ENFORCE_PFSENSE_KEY` (clé du paquet **pfSense-pkg-RESTAPI v2**, pfSense n'ayant pas d'API REST d'origine). Une fois : un alias de type *Host(s)* réservé à GHOST et la règle qui le bloque. GHOST réécrit la liste de l'alias puis applique |
| Fortigate | `GHOST_ENFORCE_BACKEND=fortigate`, `GHOST_ENFORCE_FW_URL`, `GHOST_ENFORCE_FW_LIST` (groupe d'adresses), `GHOST_ENFORCE_FORTIGATE_TOKEN` (administrateur REST, profil limité à *Firewall → Address* en écriture), `GHOST_ENFORCE_FORTIGATE_VDOM` (facultatif). Une fois : le groupe, **avec un membre de remplacement à vous** (FortiOS refuse un groupe vide), et la politique qui le refuse. GHOST crée un objet `ghost-<adresse>` par blocage, l'ajoute au groupe, puis le retire et le supprime |
| MikroTik (RouterOS v7) | `GHOST_ENFORCE_BACKEND=mikrotik`, `GHOST_ENFORCE_FW_URL`, `GHOST_ENFORCE_FW_LIST` (liste d'adresses), `GHOST_ENFORCE_MIKROTIK_USER` et `_PASSWORD` (utilisateur aux droits *api, rest-api, read, write*). Une fois : la règle `/ip firewall filter add chain=forward src-address-list=GHOST_BLOCK action=drop`, et la même en IPv6. GHOST ajoute et retire des entrées de cette liste |
| ModSecurity / Coraza | `GHOST_ENFORCE_BACKEND=plain`, `GHOST_ENFORCE_DENYLIST=/etc/modsecurity/ghost-deny.txt` ; règle : `SecRule REMOTE_ADDR "@ipMatchFromFile /etc/modsecurity/ghost-deny.txt" "id:900100,phase:1,deny,status:403,log,msg:'GHOST'"` ; rechargement selon votre serveur |

**Pilotes de pare-feu (A3), règles communes.**
- **Liste réservée à GHOST** : GHOST n'écrit que dans **une** liste (alias, groupe, liste d'adresses), jamais dans vos règles. Vous écrivez une fois la règle qui bloque ce qu'elle contient.
- **Accès à l'appareil** : HTTPS obligatoire, certificat vérifié avec les autorités du système ou votre fichier `GHOST_ENFORCE_FW_CA`. Pas de redirection suivie. Les identifiants viennent de l'environnement et n'apparaissent dans aucune erreur.
- **Contrôles au démarrage** : le pont lit la liste. Des identifiants refusés ou une liste absente empêchent le démarrage.
- **Idempotence et vérification** : une adresse déjà présente n'est pas ajoutée une seconde fois. Après chaque blocage et chaque levée, **la liste est relue** sur l'appareil. Un appareil qui répond « fait » sans avoir appliqué fait échouer l'ordre (`failed`), et rien n'est gardé.
- **États** : un ordre est `confirmed` (relu sur l'appareil, ce qui vaut pour ces pilotes et pour nftables) ou `sent` (accepté sans relecture possible : Cloudflare, liste Nginx). Ils sont visibles dans le reçu rendu à GHOST et dans `GET /orders`.
- **Ce que tient le pont** : l'échéance, les adresses protégées et l'état restent tenus par le pont, comme pour les autres cibles.

**Piège Nginx** (relevé par le labo permanent, C1) : un `location` qui répond par `return` le fait **avant** le contrôle d'accès, donc la liste `deny` n'y est pas appliquée. La liste ne protège que les `location` qui servent un contenu (`root`, `proxy_pass`…). Il faut l'inclure là où elle doit agir et vérifier le refus avec une requête de l'adresse bloquée.

Côté GHOST (`world.json`, `blue.response`) : exécuteur `api`, point d'application = l'actif qui porte `ghost-enforce`, URL `https://<actif>:8443/ghost/v1`. Le jeton `GHOST_BLUE_ENFORCE_TOKEN_ADDRESS_BLOCK` doit être identique à `GHOST_ENFORCE_TOKEN`. Voir [BLUE-REPONSE-AVANCEE.md](BLUE-REPONSE-AVANCEE.md).

## 3. Tests

- `internal/enforce/enforce_test.go` : jeton, blocage dans la liste Nginx, refus (adresse protégée, privée, durée excessive, autre action), conservation au redémarrage et levée à l'échéance, levée sur demande ; Cloudflare contre un serveur simulé.
- `internal/enforce/backend_fw_test.go` (A3) : un **simulateur fidèle de chaque API** (OPNsense, pfSense REST API v2, FortiOS, RouterOS v7), avec les formats de requête et de réponse documentés. Pour chaque pilote :
  - blocage, idempotence, relecture, levée, IPv6 ;
  - identifiants refusés (la réponse de l'appareil n'est jamais recopiée) ;
  - liste absente, réponse trop lente, appareil qui acquitte sans appliquer.
  - À travers le pont : état `confirmed`, levée, ordre non confirmé refusé et non gardé.
- `internal/blue/respond/bridge_test.go` : **de bout en bout**, l'exécuteur `api` de GHOST pilote le pont : l'adresse entre dans la liste, puis en sort à la levée.

## 4. Limites

- **Essai réel du 28 novembre 2026** : ghostd (exécuteur `api`) → ghost-enforce (TLS, jeton) → Nginx 1.24. Après les deux approbations signées, l'adresse entre dans la liste de refus et Nginx est rechargé : 403 pour elle, 200 pour les autres ; après la levée approuvée, elle en sort. L'essai a révélé qu'un blocage gelait son mandat (jeton sans débit déclaré), corrigé.
- **Pilotes de pare-feu** : nftables est essayé sur un vrai noyau (C3). OPNsense, pfSense et Fortigate sont **testés contre un simulateur de l'API documentée**, pas contre l'équipement réel. Pour MikroTik, voir le rapport A3.

- Les appels réels à l'API Cloudflare n'ont **pas** été faits (pas de compte dans l'environnement de l'audit) ; le format suit la documentation publique des *IP Access Rules*. À valider sur une zone de test.
- Le rechargement de Nginx est une commande fixée par l'administrateur. Si elle échoue, le blocage est refusé et l'état n'est pas modifié.
