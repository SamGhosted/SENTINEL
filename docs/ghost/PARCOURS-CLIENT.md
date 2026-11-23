# GHOST Red — évaluer son propre site en trois commandes

Audit du 22 novembre 2026. C'est le parcours d'un commerçant qui veut faire évaluer **son** site : il le déclare, prouve qu'il en est propriétaire, lance l'évaluation, reçoit un rapport en français clair. Aucun mandat à rédiger à la main, mais **jamais sans preuve de possession**.

```sh
ghostd engage init   -domain boutique.example -operator "Sam" -out boutique.json
#   → affiche l'enregistrement DNS TXT ou le fichier .well-known à publier
ghostd engage verify -in boutique.json
#   → vérifie la preuve (DNS d'abord, puis le fichier), l'écrit dans boutique.json
ghostd engage run    -in boutique.json -out rapport.md [-pack pack.json -trust intel-trust.json]
#   → évalue le site, affiche le bilan, écrit le rapport
```

## Ce qui est garanti

- **Preuve obligatoire et fraîche.** `run` refuse sans preuve, ou avec une preuve expirée. La preuve est faite par le module `ownership` :
  - TXT `_ghost-verification.<domaine>` ;
  - ou `https://<domaine>/.well-known/ghost-verification`, avec HTTPS vérifié, protection SSRF et adresses publiques seulement.

  Le jeton est aléatoire (32 octets) et propre à ce site.
- **Seulement le site.** Les cibles sont les adresses **publiques** que résout le domaine (16 au plus), et seulement les ports **80 et 443**. Une preuve sur un nom de domaine prouve le contrôle de ce qui répond pour ce nom sur le web, pas de tous les services d'un serveur peut-être partagé. Un domaine qui ne résout que vers des adresses privées est refusé : pour son propre réseau local, utiliser `ghostd assess`.
- **Chemin gardé.** C'est le même assemblage que `assess` : point de décision, jeton signé, contrôleur de sortie, journal. Le niveau est plafonné à **L2, lecture seule** (découverte, identification). Le rapport reprend les constats sans trafic supplémentaire : web sans chiffrement, version annoncée, certificat, TLS ancien.
- **Faiblesses connues.** Avec un paquet de veille signé (`-pack`, [VEILLE-MENACES.md](VEILLE-MENACES.md)), les versions vues sont comparées aux faiblesses connues : KEV, EPSS, NVD.
- **Rapport.** Le bilan en français liste aussi ce qui **n'a pas** été vérifié. Le rapport Markdown indique la portée exacte : domaine, adresses, méthode et date de la preuve.

## Limites

- Les en-têtes de sécurité, les pages et les formulaires relèvent de `webcheck` (L3 : campagne annoncée et approbation humaine, `ghostd autorun` sous mandat).
- Pas encore d'interface web pour ce parcours : c'est la ligne de commande. La console authentifiée reste à faire.
- `verify` a été essayé contre le vrai DNS d'un domaine sans enregistrement : refus clair. Le cas « preuve publiée » est couvert par les tests du module `ownership`, pas par un vrai domaine.

Tests : `cmd/ghostd/engage_test.go`. Ils couvrent les instructions, le refus sans preuve et avec une preuve expirée, puis une évaluation sur le site de laboratoire. Le bilan y signale un « web sans chiffrement », et le rapport donne la portée et la méthode de la preuve.
