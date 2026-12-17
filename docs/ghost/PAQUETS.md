# Paquets installables de GHOST

Chaque version (tag `ghost-vX.Y.Z`) publie, signés avec le reste via `SHA256SUMS` (voir `VERSIONS.md`) :

| Fichier | Pour quoi | Installation |
|---|---|---|
| `ghost_X.Y.Z_amd64.deb`, `ghost_X.Y.Z_arm64.deb` | serveur GHOST sur Debian 12+ ou Ubuntu 24.04+ (toutes les versions suivantes) | `sudo apt install ./ghost_X.Y.Z_amd64.deb` |
| `ghost-X.Y.Z-linux-amd64.tar.gz`, `…-arm64.tar.gz` | même contenu, sans gestionnaire de paquets | extraire l'archive, puis lancer `deploy/install.sh` |
| `ghost-agent-X.Y.Z-x64.msi` | agent des postes et serveurs Windows | `msiexec /i …` (voir plus bas) |

Avant d'installer, vérifier l'origine des fichiers : `ghostd release verify -sums SHA256SUMS -trust release-trust.json`.

## Serveur (.deb ou archive)

Le paquet place les programmes et l'installeur dans `/opt/ghost`. Le paquet ne crée pas l'instance tout seul : il faut lui donner le nom du premier administrateur et celui de l'organisation.

```
sudo /opt/ghost/deploy/install.sh --binaries /opt/ghost/bin --admin NOM --org "ORGANISATION"
```

- `--dry-run` montre chaque étape sans rien changer.
- L'installeur peut être relancé : une mise à jour garde les données, les comptes et les réglages.
- Le mot de passe et le lien TOTP du premier administrateur ne s'affichent qu'une fois.
- Retirer le paquet (`apt remove ghost`) ne supprime ni l'instance, ni ses données, ni son journal.

## Agent Windows (.msi)

```
msiexec /i ghost-agent-X.Y.Z-x64.msi /qn CONSOLE_URL=https://ghost.exemple:8771 CONSOLE_PIN=<empreinte> ENROLL_TOKEN=<jeton>
```

- L'URL, l'empreinte et le jeton à usage unique sont affichés par la console (Administration › Agents des postes).
- **Sans ces trois paramètres, l'installation est refusée.**
- **Si l'enrôlement échoue, tout est annulé.**
- Le jeton n'apparaît pas dans le journal de l'installeur.
- La désinstallation arrête et retire le service. Elle garde l'état et le journal de l'agent dans `C:\ProgramData\GHOST\agent`.
- Le `.msi` est construit sous Linux avec `wixl` (msitools) à partir de `ghost/deploy/windows/ghost-agent.wxs`. Le script `install-agent.ps1` reste disponible.

## Construire et tester

- **Construire** : `ghost/deploy/package/build.sh VERSION DOSSIER [linux|deb|msi|all]`. Il faut `dpkg-deb`, ainsi que `wixl` pour le `.msi`.
- **Tester** : le workflow `GHOST paquets` installe réellement les paquets.
  - Sur Ubuntu 24.04 avec systemd, le `.deb` est installé, puis l'instance est créée et contrôlée : services actifs, console en HTTPS, deuxième passage sans changement, instance conservée après retrait du paquet.
  - Dans un Debian 12 propre : installation du `.deb`, puis installation à blanc depuis le paquet et depuis l'archive.
  - Sur Windows, le `.msi` est installé deux fois : sans paramètres, il doit être refusé ; avec une console injoignable, il doit être annulé sans rien laisser, et sans écrire le jeton dans le journal.

## Reste à faire (dépend de toi)

- **Signature des versions** : ajouter `GHOST_RELEASE_KEY` et `GHOST_RELEASE_KEY_ID` dans les secrets GitHub du dépôt. Sans ces secrets, aucune version n'est publiée.
- **Signature Authenticode** du `.msi` et de `ghost-agent.exe` : il faut un certificat de signature de code. Sans lui, Windows SmartScreen avertit à l'installation.
- **Essai complet de l'agent Windows face à une vraie console** : l'enrôlement réussi n'est pas encore testé en CI.
