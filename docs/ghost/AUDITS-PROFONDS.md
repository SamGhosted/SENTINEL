# Audits plus profonds et avis des fournisseurs (E5)

## Technologies web

Le contrôle web (`webcheck`, niveau L3, soumis au point de décision et à l'approbation) identifie maintenant, dans les réponses qu'il lit déjà :
- le **serveur** : nginx, Apache, IIS, Tomcat, Jetty, LiteSpeed, OpenResty… ;
- le **langage** et sa version : PHP, Python, Java ;
- le **framework** : Express, ASP.NET, Laravel, Django, Angular, React, jQuery… ;
- le **CMS** et sa version : WordPress, Drupal, Joomla, TYPO3, PrestaShop.

Il s'appuie sur les en-têtes, les noms de cookies, les balises `generator`, les chemins caractéristiques et les fichiers caractéristiques. Aucune requête supplémentaire n'est envoyée : les fichiers caractéristiques sont des chemins à déclarer dans la revue (`webtech.Suggested()`), par exemple `/readme.html`, `/CHANGELOG.txt`, `/administrator/manifests/files/joomla.xml`, `/rest/admin/application-version` (Juice Shop) ou `/login.php` (DVWA).

Seuls des libellés fixes et des versions de forme stricte entrent dans la preuve, jamais le texte brut de la cible.

```
ghostd advisories web -in webcheck.json -cve cvedata.json -eol bases/eol -dir bases/avis
```

Cette commande croise les technologies trouvées avec :
- les fins de support ;
- les vulnérabilités connues (jeu `ghost.cvedata.v1` du moteur `vuln`) ;
- les avis.

## Vulnérabilités des produits (NVD)

Le flux NVD CVE 2.0 par CPE existe depuis la correction C9 : `threatintel.NVD`, table de correspondance « produit relevé → CPE », clé d'API facultative. Il est utilisé par `ghostd intel build`, puis par le moteur `vuln` pendant `assess` (option `-cve`).

## Avis des constructeurs (CSAF 2.0) et du CERT-FR

- `ghostd advisories sync -provider provider-metadata.json -dir bases/avis` télécharge hors bande, en HTTPS uniquement, les documents listés par le `changes.csv` d'un fournisseur CSAF : Cisco, Siemens, Red Hat, Microsoft ou tout fournisseur qui publie un `provider-metadata.json`. Seuls les documents CSAF 2.0 bien formés sont gardés.
- Les avis et alertes du **CERT-FR** se déposent dans le même répertoire, sous forme de leur export JSON (`https://www.cert.ssi.gouv.fr/avis/<référence>/json/`). Les tournures usuelles des systèmes affectés sont lues, par exemple « versions 7.2.x antérieures à 7.2.11 ».
- Le rapprochement avec l'inventaire porte sur l'éditeur, le produit et la version : version exacte, plage `vers:` de CSAF, ou bornes. Il est ensuite croisé avec le **catalogue KEV**.

## Firmware des équipements réseau

- Par **SNMP ENTITY-MIB** : `entPhysicalMfgName`, `entPhysicalModelName`, `entPhysicalSoftwareRev`, et `sysDescr`.
- Par la sortie de **`show version`** : Cisco IOS, IOS XE et NX-OS, Juniper Junos, FortiOS, MikroTik RouterOS.

```
ghostd advisories match -dir bases/avis -snmp sw1=sw1.walk -show fw1=fw1-version.txt -kev kev.json -format findings -out avis.json
```

## Cycle de vie

Une table intégrée, datée de novembre 2026, couvre Windows 10 et 11, Windows Server, Debian, Ubuntu, RHEL, CentOS, PHP, WordPress, Drupal et Tomcat. Les fichiers d'endoflife.date téléchargés hors bande (`-eol DIR`, un `<produit>.json` par produit) la complètent et priment.

Les versions hors support, ou dont la fin de support tombe dans les 180 jours, sont signalées avec la version cible : le dernier cycle supporté.

## Corrections précises

Chaque constat donne la version cible et le lien de l'avis, par exemple : « Mettre à jour Cisco IOS XE de la version 17.09.03 vers la version 17.9.4 ou plus récente (avis cisco-sa-… : lien) ». Les règles `ADVISORY-VENDOR`, `ADVISORY-KEV` et `ADVISORY-END-OF-LIFE` ont leur texte dans `internal/report/remediation.go`.

## Tests et critère de fin

- `TestFirmwareMatchedToCSAF` : un Cisco IOS XE 17.09.03 lu par SNMP est rapproché de l'avis CSAF du CVE-2023-20198 (KEV). Un FortiOS 7.2.8 est rapproché d'un avis CERT-FR. Une version corrigée et un IOS « classique » ne le sont pas.
- `TestLabSites` : Juice Shop (Express, Angular, version de l'API), DVWA (Apache, PHP, version de la page) ainsi que WordPress et Drupal sont identifiés à partir de réponses enregistrées.

## Ce qui reste (laboratoire et réseau)

- Le critère sur Metasploitable 2, Juice Shop et DVWA réels : il faut le réseau du labo.
- Le téléchargement réel des flux CSAF, CERT-FR et endoflife.date : il faut Internet.
- La collecte SNMP en ligne : le moteur `snmpaudit` existe ; il reste à brancher son relevé ENTITY-MIB sur `advisories`.
