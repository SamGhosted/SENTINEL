# GHOST Maison : protéger le réseau de la maison

*21 décembre 2026. Pour les particuliers et les familles, sans connaissances en informatique. GHOST n'analyse que le réseau de la maison, après votre confirmation qu'il vous appartient.*

## Ce que fait GHOST Maison

| Il surveille | Ce que vous voyez |
|---|---|
| Les appareils qui se connectent au réseau | « Un appareil inconnu est apparu » ; vous dites s'il est à vous, ou vous le refusez |
| Les sites dangereux que les appareils essaient de joindre | le site est bloqué, l'appareil concerné est signalé |
| Les ouvertures de la box vers Internet (UPnP) | la caméra, le NAS ou le PC visible depuis Internet, avec un bouton « Fermer » |
| Les failles activement exploitées sur vos appareils (après « Analyser mon réseau ») | l'appareil et ce qu'il faut mettre à jour |
| L'état de vos ordinateurs (avec l'agent GHOST) | antivirus ou pare-feu coupé, bureau à distance ouvert, mots de passe essayés, nouvel administrateur |

GHOST regroupe ces signaux en **problèmes**. Chacun est expliqué en cinq points : ce qui s'est passé, pourquoi c'est suspect, ce qui est en jeu, le niveau de risque et que faire, dans l'ordre. Exemple : un PC dont l'antivirus a été coupé **et** qui contacte un site malveillant devient un seul problème critique, pas deux alertes.

La note sur 10 de l'accueil résume l'état de la maison et dit pourquoi elle n'est pas à 10.

**Vie privée.** Le filtre ne garde que les accès **bloqués** (date, appareil, site). Le reste de votre navigation n'est écrit nulle part. Rien n'est envoyé hors de la maison, à part les questions DNS ordinaires transmises à Quad9 (résolveur public suisse, sans journal des adresses).

## Installer

### Sur un PC ou un mini-PC Linux (Ubuntu 24.04+, Debian 12+, Raspberry Pi 64 bits)

La machine doit rester allumée et branchée sur la box (de préférence par câble).

```
curl -fsSL https://raw.githubusercontent.com/SamGhosted/SENTINEL/main/ghost/deploy/maison.sh -o maison.sh
sudo bash maison.sh
```

Le script télécharge la dernière version **signée**, vérifie les empreintes et la signature, installe GHOST, puis le règle pour la maison :
- console et filtre DNS joignables depuis le réseau de la maison seulement ;
- les listes de sites dangereux sont tenues à jour chaque jour.

Il affiche ensuite un **lien de premier accès**. Ouvrez-le dans le navigateur pour choisir le mot de passe et la double authentification.

À savoir : la toute première vérification fait confiance au téléchargement depuis GitHub (HTTPS) pour le script et la clé de publication. Les mises à jour suivantes sont vérifiées par GHOST déjà installé.

### Sur un PC Windows 11

GHOST fonctionne sous Linux ; sous Windows il s'installe dans WSL, que Windows fournit.
1. Téléchargez `installer-maison.ps1` (dossier `ghost/deploy/windows` du dépôt).
2. Clic droit sur PowerShell › « Exécuter en tant qu'administrateur ».
3. Lancez : `powershell -ExecutionPolicy Bypass -File .\installer-maison.ps1`.

Si Windows demande un redémarrage après l'installation de WSL : redémarrez, puis relancez le script.

Le script :
- règle le réseau « miroir » de WSL, pour que GHOST voie la maison comme le PC ;
- ouvre aux appareils de la maison le DNS (53) et la console (8770), et rien d'autre ;
- démarre GHOST à l'ouverture de session.

Il faut **Windows 11 22H2 ou plus récent**. Avec Windows 10, utilisez un petit PC Linux ou un Raspberry Pi.

Le PC doit rester allumé pour protéger la maison. Si ce n'est pas possible, préférez un mini-PC ou un Raspberry Pi (moins de 10 W).

## Premiers pas dans la console

1. **Ma maison › Accueil › « Analyser mon réseau »** : GHOST découvre les appareils et leurs services, en lecture seule. Le résultat arrive en quelques minutes.
2. **Appareils** : pour chaque appareil, cliquez « Modifier ». Donnez-lui un nom (« Téléphone de Léa ») et dites s'il est à vous. Un appareil refusé qui revient déclenche une alerte.
3. **Protection** : vérifiez que le filtre est actif. Fermez les ouvertures de la box que vous n'utilisez pas. Ajoutez au besoin vos propres sites à bloquer (contrôle parental).
4. **Mes ordinateurs** : installez l'agent GHOST sur vos PC Windows. Pour cela, allez dans Administration › Agents des postes, puis lancez `install-agent.ps1` sur le PC avec le jeton affiché. L'agent indique alors ce qu'il faut corriger. Une correction se fait en une ligne, **sur l'ordinateur lui-même** et par vous : `ghost-agent corriger antivirus` (ou `pare-feu`, `bureau-a-distance`). Elle est inscrite dans le journal de l'agent avant d'être faite. GHOST ne prend jamais la main à distance.

Le mode d'affichage « Maison » (Administration › Préférences) masque tout ce qui sert aux entreprises.

## Faire passer les appareils par le filtre (réglage de la box)

Le filtre protège les appareils qui lui posent leurs questions DNS. Le plus simple est de donner l'adresse de la machine GHOST comme **DNS** dans la box : tous les appareils la reçoivent automatiquement. L'adresse s'affiche à la fin de l'installation (par exemple `192.168.1.50`). Pour qu'elle ne change pas, réservez-la dans la box (« bail DHCP statique » ou « adresse IP fixe »).

| Box | Où régler le DNS |
|---|---|
| Freebox (Free) | mafreebox.freebox.fr › Paramètres de la Freebox › DHCP › « Serveurs DNS » : mettre l'adresse de GHOST en premier |
| Bbox (Bouygues) | mabbox.bytel.fr › Services de la box › DHCP › DNS : choisir « Personnalisé » |
| SFR Box | 192.168.1.1 › Réseau › DHCP : champs DNS, si votre modèle les propose |
| Livebox (Orange) | la plupart des Livebox **ne permettent pas** de changer le DNS donné aux appareils : réglez-le appareil par appareil (ci-dessous) |

Si la box ne le permet pas, réglez le DNS sur chaque appareil à protéger.
- **Windows** : Paramètres › Réseau et Internet › Wi-Fi (ou Ethernet) › propriétés du réseau › Attribution du serveur DNS › Modifier › Manuel › IPv4 : adresse de GHOST.
- **Android** : réglage par réseau Wi-Fi (Options avancées › Paramètres IP › Statique), ou laisser ; le « DNS privé » d'Android contourne le filtre.
- **iPhone / iPad** : Réglages › Wi-Fi › (i) › Configurer le DNS › Manuel.

Pour vérifier : la page Protection indique le nombre d'appareils qui passent par le filtre.

Point d'attention : si la machine GHOST s'éteint, les appareils réglés sur elle n'ont plus Internet. Sur la box, ajoutez si possible un second DNS (par exemple `9.9.9.9`) : il servira de secours.

## Ce que GHOST Maison ne fait pas

- Il ne remplace pas l'antivirus des ordinateurs : il vérifie qu'il est actif.
- Il ne voit pas les appareils qui utilisent leur propre DNS chiffré (certains navigateurs, Android « DNS privé »). Ils restent surveillés pour le reste : présence, ouvertures de la box, failles.
- Il n'agit jamais hors du réseau de la maison, et n'efface aucune trace : toutes ses actions sont dans le journal (Administration › Journal).

## En cas de problème

| Symptôme | Que faire |
|---|---|
| « Le filtre n'est pas démarré » | `sudo systemctl status ghost-dns@main` ; sous Ubuntu, le service se règle sur l'adresse de la machine (fichier `/etc/ghost/main/dns.env`) |
| Plus d'Internet sur un appareil | vérifiez que la machine GHOST est allumée ; remettez le DNS automatique sur l'appareil |
| Un site légitime est bloqué | signalez-le, et en attendant réglez le DNS de cet appareil sur automatique |
| Windows : GHOST ne voit aucun appareil | le réseau miroir de WSL n'est pas actif : relancez `installer-maison.ps1`, puis `wsl --shutdown` |
