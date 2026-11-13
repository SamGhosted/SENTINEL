# SENTINEL – Comptes mineurs

> Code : `sentinel/crates/sentinel-core` (`family.rs`), application par `sentinel-msg`. Architecture : §8. Décision : D34.

## Règle

En mode maillé, sans serveur pour vérifier les âges, un compte mineur n'échange des messages **qu'avec son groupe familial**, dont les clés ont été établies par les parents (vérification en personne). C'est la seule façon de garantir « pas de messagerie privée entre adultes et mineurs » (CdC §2.1).

## Fonctionnement

1. **Mise en place** : sur le téléphone de l'enfant, un parent est épinglé **en personne** (QR code). Le parent signe la **liste familiale** : membres (empreinte, clé de signature, rôle : parent, mineur, proche, nom).
2. Le téléphone de l'enfant n'accepte la liste que si elle est signée par le parent épinglé, que ce parent y figure comme parent et que l'enfant y figure comme mineur.
3. **Mises à jour** : signées par un parent de la liste **en vigueur**, avec un numéro de version strictement plus grand. Un proche, l'enfant ou un inconnu ne peut pas signer de liste ; une liste modifiée est refusée ; un retour à une version antérieure est refusé.
4. **Application** dans la messagerie, dans les deux sens : un message d'une clé hors de la liste est refusé à la réception ; l'enfant ne peut ni écrire à quelqu'un hors de la liste, ni ajouter un tel contact, même par QR code.
5. **Groupes** : l'enfant ne rejoint que des groupes administrés par un parent.

## Tests (critère §14)

`crates/sentinel-core/tests/minors.rs` : un inconnu qui a photographié le QR code de l'enfant ne peut pas lui écrire ; l'enfant ne peut ni l'ajouter ni lui écrire ; les membres de la famille passent ; listes forgées, modifiées, signées par un non-parent ou plus anciennes refusées ; retrait d'un proche effectif ; mise en place refusée si le parent épinglé ou l'enfant ne correspondent pas.

## Hors code

Le cadre juridique (consentement parental, âges selon les pays, RGPD) doit être validé par un juriste. Les espaces jeunesse de COMMUNITY (en ligne, modération renforcée) dépendent d'une modération humaine.
