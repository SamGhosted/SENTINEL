# Analyse authentifiée des vulnérabilités (`ghost-pkgvuln`)

Branche : `claude/ghost-analyse-authentifiee`.

## Pourquoi

Les scanners du marché (Nessus, Qualys, Rapid7…) tirent l'essentiel de leur précision des **analyses authentifiées** : ils lisent la liste exacte des paquets installés et la comparent aux versions **corrigées publiées par la distribution**. Comparer la version « amont » (ce que faisait GHOST jusqu'ici) donne de faux positifs : Debian ou Ubuntu corrigent une faille sans changer le numéro amont (`openssl 3.0.11-1~deb12u2` vulnérable, `3.0.11-1~deb12u3` corrigé).

## Comment

1. **Inventaire** : le collecteur Linux en lecture seule (`collect-linux.sh`) exporte désormais `data.packages` : écosystème OSV exact de la distribution (`Debian:12`, `Ubuntu:24.04:LTS`, `AlmaLinux:9`, `Rocky Linux:9`, `Alpine:v3.20`), gestionnaire (dpkg, rpm, apk), et pour chaque paquet : nom, version exacte, **paquet source** (c'est lui que citent les avis Debian et Ubuntu), architecture.
2. **Base** : `ghost-pkgvuln update -ecosystem "Debian:12" -out /var/lib/ghost/pkgdb` télécharge l'archive OSV de la distribution (hors évaluation, seul composant qui touche le réseau) et construit un **index compact de la version de la distribution**, écrit de façon atomique : un téléchargement raté garde l'index précédent. Sites isolés : copier `all.zip` à la main puis `ghost-pkgvuln index`.
3. **Analyse**, hors ligne : `ghost-pkgvuln assess -in srv1.json,srv2.json -db /var/lib/ghost/pkgdb [-kev kev.json] [-epss epss.csv.gz] [-format text|json|findings]`.

## Exactitude

- Comparaison des versions selon les **règles de chaque distribution** : dpkg (Debian Policy 5.6.12), rpmvercmp (RPM, y compris `~` et `^`), apk (Alpine).
- Le comparateur dpkg a été confronté au vrai `dpkg --compare-versions` sur **3 000 paires de versions réelles : 0 désaccord**. RPM et Alpine sont vérifiés sur des cas de référence (pas d'outil de référence dans l'environnement de développement) : à confronter à `rpmdev-vercmp` et `apk version -t` sur une vraie machine.
- Une version égale ou supérieure à la version corrigée n'est **pas** signalée ; une fiche retirée (*withdrawn*) est ignorée ; une fiche illisible est **comptée**, jamais ignorée en silence.
- Confiance « confirmée » : la donnée vient de la base des paquets installés, pas d'une bannière.

## Priorisation

- Gravité : score CVSS v3 quand l'avis en donne un, sinon priorité de la distribution.
- **Exploitée dans le monde** (catalogue CISA KEV) ou **EPSS ≥ 0,5** : gravité élevée quelle que soit la note de base ; EPSS ≥ 0,1 relève une gravité faible.
- Le rapport texte regroupe **par paquet source** : une mise à jour corrige souvent des dizaines de CVE (le noyau Linux en corrigeait 590 lors de l'essai).
- Les faiblesses **sans correctif publié** sont comptées à part, avec une recommandation de réduction d'exposition.

## Essai réel

Sur le conteneur de développement (Ubuntu 24.04 LTS, 837 paquets, base OSV Ubuntu complète : 75 000 fiches) : **6 paquets source à mettre à jour** (noyau, apt, OpenJDK, GStreamer…), révisions Ubuntu correctement distinguées. Construction de l'index de la version (une fois par mise à jour de la base) : 1 min 56 s, 8,5 Mo (contre 821 Mo d'archive), 534 769 avis sur 2 499 paquets ; **analyse d'une machine : 3 secondes**, résultats identiques à la lecture directe de l'archive.

## Windows

OSV ne couvre pas les logiciels Windows. Ajouts :
- le collecteur exporte la **build, l'édition, les logiciels installés et les correctifs (KB)** ;
- nouveau contrôle **`WIN-OS-SUPPORTED`** (critique) : version de Windows encore maintenue, d'après la politique de cycle de vie de Microsoft et la date du relevé (Windows 10 depuis le 14 octobre 2025, Server 2012 R2…) ; une build inconnue reste « non évaluée ».

Reste à faire : correctifs mensuels manquants à partir des bulletins Microsoft (API MSRC / CVRF), et logiciels tiers Windows (base NVD).

## Collecte de parc

- Linux : `ansible-playbook -i inventaire.ini collectors/fleet/collect-linux.yml -e out=./exports` (le script est exécuté, pas laissé sur les machines).
- Windows : `collectors/fleet/collect-windows-fleet.ps1 -Computers (Get-Content postes.txt) -Out .\exports` (PowerShell Remoting, script transmis en mémoire).

## Limites

- Un paquet corrigé ne protège qu'après redémarrage du service (ou de la machine pour le noyau).
- Les logiciels installés hors gestionnaire de paquets (archives, conteneurs, bibliothèques de langages) relèvent de l'import Trivy.
- RPM : si le paquet installé porte une *epoch* que l'avis omet, la comparaison peut conclure à tort « corrigé » : à vérifier sur des données réelles AlmaLinux ou Rocky.
