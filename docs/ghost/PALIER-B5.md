# Palier B5 — vérification de la détection (§15.2) et graphe des identités (§15.3)

Deux capacités distinctes de la phase 7. Vocabulaire neutre (voir
`docs/GLOSSAIRE.md`). Les deux restent en lecture seule ou sans effet
destructeur, consignées avant action, *fail closed*.

## §15.3 — graphe des identités (L2, lecture seule) — FAIT (local)

Paquet `internal/idgraph`. Cœur d'analyse hors ligne, sans réseau : il ingère
un instantané fourni par le client (principaux — comptes, groupes, rôles,
identités de service —, relations d'accès entre eux, et quels actifs sont
critiques) et calcule les chemins d'élévation de privilèges qui mènent d'une
identité d'entrée à un actif critique, puis classe les relations à couper selon
le nombre de chemins où elles apparaissent.

- Raisonnement par accessibilité (polynomial, borné) : pour chaque entrée, les
  actifs critiques atteignables et un chemin d'exemple le plus court vers
  chacun. Pas d'énumération exponentielle de tous les chemins.
- Les recommandations sont une heuristique (« cette relation est sur N des
  chemins trouvés »), pas une coupe minimale prouvée — le rapport le dit.
- Bornes strictes (nœuds, arêtes, résultats), ordre fixe → mêmes octets pour le
  même instantané. Émet des *findings* (§13) : un par chemin, gravité haute,
  confiance « probable » (déduit d'une configuration).
- La **collecte** de l'instantané (lecture d'Active Directory, d'Entra ID ou
  des rôles cloud via un compte en lecture fourni par le client) est une étape
  L2 distincte, à venir, qui passera par le chemin gardé comme tout moteur ;
  ce paquet est ce qu'on alimente avec ses données. Séparer l'analyse de la
  collecte garde la partie à risque (un compte en lecture) petite et auditable.

## §15.2 — vérification de la couverture de détection (L3) — À FAIRE (session cloud)

But : rejouer des techniques connues (référencées MITRE ATT&CK) **sans charge
nuisible** — des actions qui produisent les mêmes traces qu'une attaque sans
effet destructeur —, puis comparer ce que le registre de GHOST dit avoir fait à
ce que la détection du client a réellement vu, technique par technique, pour en
tirer une carte de couverture et les règles à ajouter.

Invariants :

1. **Sans charge nuisible.** Chaque technique rejouée est bénigne et bornée :
   elle vise à être *détectée*, pas à obtenir un accès ni à altérer le système.
   Catalogue explicite de techniques sûres, chacune décrite par la trace
   qu'elle produit et son identifiant ATT&CK.
2. **Niveau L3, encadré §12.** Passe par le chemin gardé complet (mandat →
   point de décision → cadre de campagne → approbation → jeton → egress →
   isolation). Déconfliction (§12.1) **ou** test à l'aveugle prévu au mandat.
3. **Tout par l'egress**, *fail closed*, preuve déterministe, minimisation des
   données (§13) : la preuve dit quelle technique a été rejouée et quand, pas de
   contenu sensible.
4. **La carte de couverture** se construit en reliant le registre de GHOST (ce
   qui a été fait, horodaté, par technique) à un relevé des détections du client
   fourni en entrée. Résultat : par technique, « détectée / non détectée /
   partielle », et la liste des règles manquantes. Émet des *findings* : une
   technique non détectée est une faiblesse de couverture (gravité selon la
   criticité de la technique), confiance « confirmée » si le rejeu a bien eu
   lieu.

Découpage : un moteur `internal/engines/detectcheck` (rejeu L3, calqué sur le
patron `active`/`investigate`) pour la partie réseau, et un comparateur de
couverture (peut vivre dans le même paquet ou un paquet d'analyse dédié,
calqué sur `internal/idgraph` pour la partie hors ligne). Brancher le moteur de
rejeu dans le module *red* et mettre à jour les tests « doré » de la liste des
moteurs. Revue Opus (D16) puis fusion.
