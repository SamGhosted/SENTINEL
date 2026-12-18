# Mettre GHOST à jour

La mise à jour se fait sur le serveur GHOST, dans un terminal. Rien n'est perdu : comptes, mandats, journal, résultats et certificats sont conservés.

## Avec un paquet publié

```
sudo apt install --reinstall ./ghost_X.Y.Z_amd64.deb
sudo /opt/ghost/deploy/install.sh --binaries /opt/ghost/bin --admin VOTRE_NOM --org "VOTRE ORGANISATION" --console-addr 0.0.0.0:8770 --allow RÉSEAUX
```

Reprenez **les mêmes valeurs** qu'à l'installation :

- le nom de l'administrateur est dans `/etc/ghost/main/admin` ;
- l'organisation est dans `/etc/ghost/main/console.env` (ligne `GHOST_ORG`) ;
- `--allow` liste les réseaux qui joignent la console (administrateurs et machines avec un agent Apicu).

## Depuis les sources (laboratoire)

```
cd ~/SENTINEL && git pull
export PATH=$PATH:/usr/local/go/bin
ghost/deploy/package/build.sh 0.1.0 /tmp/ghost-pkg deb
sudo apt install --reinstall /tmp/ghost-pkg/ghost_0.1.0_amd64.deb
sudo /opt/ghost/deploy/install.sh --binaries /opt/ghost/bin --admin VOTRE_NOM --org "VOTRE ORGANISATION" --console-addr 0.0.0.0:8770 --allow RÉSEAUX
```

## Vérifier

```
systemctl status ghost@main ghost-console@main
```

Les deux services doivent être `active (running)`. Si l'installeur a réémis l'autorité de certificat (son empreinte est affichée à la fin), l'équipe informatique la redistribue aux postes (« Installer GHOST », §3).
