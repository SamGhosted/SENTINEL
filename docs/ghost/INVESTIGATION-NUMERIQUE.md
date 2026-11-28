# Investigation numérique (E25)

GHOST collecte les traces d'un incident en lecture seule, les conserve selon une chaîne de conservation inspirée de l'ISO/IEC 27037, les ordonne dans une chronologie unique et produit un dossier d'investigation scellé.

## Collecte : lecture seule, sur décision de l'administrateur

Chaque collecte porte un numéro de dossier, le nom de l'administrateur qui la décide et un motif. Cette décision est inscrite au registre signé **avant** toute lecture : si le journal est indisponible, rien n'est collecté.

La liste des artefacts est fixée par GHOST (`forensics.LinuxArtefacts`, `forensics.WindowsArtefacts`), et l'appelant ne peut pas y ajouter de commande. Chaque artefact indique son effet sur la machine examinée, qui est recopié dans la preuve :
- **lecture** : l'heure d'accès (atime) peut être mise à jour ;
- **commande** : un processus de lecture est lancé ;
- **copie fantôme Windows** : elle est créée puis supprimée.

| Système | Artefacts |
|---|---|
| Linux | comptes et groupes ; journaux auth, secure et syslog ; crontab, cron.d et crontabs des utilisateurs ; clés SSH autorisées ; historiques bash et zsh ; connexions passées (`last`) ; processus ; connexions réseau ; modules chargés ; services et minuteries ; binaires et fichiers temporaires modifiés depuis 30 jours |
| Windows | journaux Sécurité, Système et PowerShell (création de comptes, groupes, ouvertures de session, tâches planifiées, services, effacement des journaux, scripts) ; tâches planifiées ; services ; Prefetch ; LNK ; liste des copies fantômes ; ruches SAM, SYSTEM, SOFTWARE et NTUSER.DAT et Amcache, copiées depuis une copie fantôme |

Trois façons de collecter :
1. **Collecteur lancé sur la machine** par l'administrateur ou l'agent : `collectors/collect-forensic-linux.sh` et `collect-forensic-windows.ps1`. Ils écrivent un répertoire avec un fichier `SHA256SUMS`.
   ```
   ghostd forensics collect -case INC-2026-007 -from /mnt/usb/lnx -host lnx -admin sam -reason "compte inconnu"
   ```
2. **Image montée en lecture seule** : `-image -from /mnt/image`. Seuls les fichiers sont lus.
3. **SSH en lecture** (`forensics.SSHSource`) :
   - la clé d'hôte est épinglée ;
   - la connexion passe par le dialer de GHOST (périmètre) ;
   - seules les commandes fixes sont lancées ;
   - le compte en lecture vient du coffre (E2).

   Elle est appelée par l'étape de collecte d'une intervention autorisée. WinRM est couvert par le collecteur PowerShell lancé à distance.

## Chaîne de conservation

Pour chaque élément, sont inscrits au registre signé **avant** son stockage :
- l'empreinte SHA-256 ;
- l'heure ;
- l'origine (machine et chemin, ou commande) ;
- l'auteur ;
- l'outil ;
- l'effet sur la source.

L'élément est ensuite stocké chiffré en AES-256-GCM (bibliothèque standard de Go). La clé est un fichier de 32 octets hors de Git (`DATA/forensics.key`, ou `GHOST_FORENSICS_KEY_FILE`), à sauvegarder dans le coffre.

Chaque accès ultérieur (`Read`) est journalisé avant lecture, avec son motif. Le contenu est alors revérifié contre son empreinte. Un élément modifié sur le disque est refusé, car l'authentification de GCM échoue.

- **Mémoire vive et image disque** : elles sont faites avec des outils spécialisés et, pour un disque, un bloqueur d'écriture. GHOST enregistre l'acquisition sans conserver l'image : empreinte, opérateur, outil, numéro de scellé, bloqueur, lieu de conservation.
  ```
  ghostd forensics register -case INC-2026-007 -kind disk -name lnx-sda.E01 -origin "lnx /dev/sda" -sha256 … -tool "FTK Imager 4.7" -blocker "Tableau T35u" -seal S-000123 -kept-at "coffre, armoire 2" -admin sam
  ```
- **Vérification** : `ghostd forensics verify -case …` relit le registre (signatures vérifiées) et contrôle, pour chaque preuve, que l'empreinte inscrite est celle du contenu conservé.

## Analyse

- **Chronologie unifiée** : journaux et artefacts sont lus et ordonnés. Les heures tirées de la date de modification d'un fichier sont marquées « approx. ». Les événements retenus sont :
  - comptes créés ou modifiés ;
  - sessions ouvertes ou refusées ;
  - sudo ;
  - tâches planifiées, services et clés SSH ;
  - commandes d'archivage, d'envoi, de compte, de persistance et d'effacement de traces ;
  - archives créées ;
  - Prefetch et LNK ;
  - événements Windows.
- **Indicateurs** (`-ioc fichier.json` : adresses, domaines, empreintes, chaînes) cherchés dans tous les artefacts. Les règles YARA d'E8 se branchent par l'interface `Scanner` ; en attendant, de simples règles de chaînes sont disponibles.
- **Exfiltration** :
  - archivage puis envoi par la même machine dans un délai de 2 h ;
  - outils de transfert (scp, rsync, curl -T, rclone, aws s3 cp…) ;
  - volumes sortants par destination dans les flux (`-flows`, au format des flux d'E4) ;
  - destinations inhabituelles par rapport à `-known`.

## Dossier d'investigation

`ghostd forensics analyse -case … -admin … -title … -incident CASE-12 -nis2 NIS2-2026-003 -out dossier/` produit le dossier en JSON et en texte, chacun avec un sceau Ed25519 détaché (comme les rapports, E11), et inscrit leurs empreintes au registre. Il contient :
- les faits ;
- les signes d'exfiltration ;
- les indicateurs trouvés ;
- la chronologie ;
- les preuves avec leur chaîne de conservation ;
- la vérification au registre ;
- les limites.

Il est relié au dossier d'incident (E16) et au registre NIS2 par leurs références.

## Critère de fin (test)

`TestScenarioLnx` simule `lnx` après le scénario suivant :
1. connexion SSH ;
2. compte `svc-backup` d'UID 0 ajouté ;
3. tâche planifiée `/etc/cron.d/sync` ;
4. clé SSH ajoutée ;
5. `tar` de `/srv/clients`, puis `curl -T` vers l'extérieur.

La collecte passe par SSH (serveur en mémoire, clé épinglée) et retrouve chaque trace. La chronologie les ordonne, l'exfiltration (archivage puis envoi, volume) et les indicateurs sont signalés. Chaque preuve se vérifie par son empreinte dans un vrai registre signé, et une preuve altérée est détectée. Le dossier exporté se vérifie avec son sceau.

## Ce qui reste (laboratoire)

- Le scénario sur la vraie machine `lnx` du labo : les commandes sont prêtes.
- La collecte par l'agent (palier 3) : elle reprendra les mêmes artefacts.
- Les règles YARA d'E8 : E8 n'est pas sur `main`.
- La lecture détaillée des ruches, d'Amcache et de ShimCache : elle relève d'outils spécialisés, et GHOST conserve ces fichiers comme preuves.
- Le rattachement automatique au dossier d'incident d'E16 : la branche E16 n'est pas encore fusionnée.
