// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package report

// remediationLibrary maps a finding rule to concrete remediation guidance
// (lab correction C12: one generic sentence for every rule helped nobody).
// An unknown rule falls back to defaultRemediation. The guidance is
// advisory text for the client's report, not an instruction GHOST acts on.
var remediationLibrary = map[string]string{
	"ACTIVE-EXPOSED-RESOURCE": "Restreindre la ressource : exiger une authentification et des droits, ou la retirer de la surface exposée " +
		"(Nginx : location ~ /\\.(git|env) { deny all; } ; supprimer les copies de sauvegarde et les dépôts du répertoire publié). Confirmer la fermeture par une contre-évaluation.",
	"INVESTIGATE-SENSITIVE-CONTENT": "Retirer ou protéger le contenu exposé et changer tout secret qui était lisible (le considérer comme compromis). " +
		"Ajouter un contrôle d'accès pour que le chemin ne soit plus lisible anonymement.",
	"IDGRAPH-ESCALATION-PATH": "Couper la relation d'élévation mise en évidence (appartenance, rôle ou délégation inutile), appliquer le moindre privilège, " +
		"en commençant par les coupures que l'analyse classe comme couvrant le plus de chemins.",
	"DETECTCHECK-COVERAGE-GAP":       "Ajouter ou ajuster une règle de détection pour que la trace de la technique lève une alerte, puis relancer le contrôle de couverture.",
	"DETECTCHECK-TECHNIQUE-REPLAYED": "Information : la trace de la technique a été émise comme référence de comparaison. Aucune correction en soi.",
	"REMEDIATE-CHANGE-APPLIED":       "Information : un changement réversible et approuvé a été appliqué et maintenu. Garder le plan de retour arrière enregistré.",
	"REMEDIATE-CHANGE-ROLLED-BACK":   "Information : un changement approuvé n'a pas tenu et le retour arrière déclaré a été exécuté. Chercher pourquoi.",

	// Web checks under mandate (lab correction C34).
	"WEBCHECK-MISSING-HEADER": "Ajouter l'en-tête au serveur web. Nginx : add_header X-Content-Type-Options nosniff always; add_header X-Frame-Options DENY always; " +
		"add_header Referrer-Policy strict-origin-when-cross-origin always; add_header Content-Security-Policy \"default-src 'self'\" always; " +
		"et, en HTTPS, Strict-Transport-Security max-age=31536000. Apache : Header always set … (module headers). Vérifier la CSP sur une page de test avant de la généraliser.",
	"WEBCHECK-DIR-LISTING":   "Désactiver la liste automatique du contenu des répertoires (Nginx : autoindex off ; Apache : Options -Indexes ; IIS : directoryBrowse enabled=false).",
	"WEBCHECK-OPEN-REDIRECT": "N'accepter comme cible de redirection que des chemins internes ou une liste fixe de domaines ; refuser toute adresse absolue fournie par l'utilisateur.",
	"WEBCHECK-OUTPUT-ENCODING": "Encoder systématiquement les données renvoyées dans la page selon leur contexte (HTML, attribut, JavaScript), avec le moteur de gabarits du framework ; " +
		"ajouter une Content-Security-Policy stricte en seconde barrière.",
	"WEBCHECK-ERROR-DISCLOSURE": "Désactiver l'affichage des erreurs détaillées en production (mode debug, traces) ; journaliser les détails côté serveur et renvoyer un message générique.",
	"WEBCHECK-SQL-INJECTION":    "Urgent : utiliser des requêtes paramétrées (requêtes préparées) partout, ne jamais concaténer d'entrée utilisateur dans une requête SQL ; appliquer le moindre privilège au compte de la base ; ajouter un WAF en seconde barrière. La preuve est par le temps, sans extraction de données.",
	"DISC-SERVICE-EXPOSED":      "Vérifier que ce service doit être joignable depuis le réseau ; sinon le fermer ou le filtrer au pare-feu.",
	"FINGERPRINT-SERVICE":       "Information : service identifié. Vérifier sa version et qu'il est nécessaire.",

	// Network assessment (netmap).
	"NETMAP-DEVICE": "Information : vérifier que cette machine est connue et inventoriée ; une machine inconnue doit être identifiée ou retirée du réseau.",
	"NETMAP-OPEN-PORT": "Vérifier que ce service est nécessaire. Sinon, l'arrêter et le désactiver au démarrage ; s'il l'est, le limiter " +
		"aux adresses qui en ont besoin (pare-feu de l'hôte ou du réseau) et le tenir à jour.",
	"NETMAP-CLEARTEXT-ADMIN": "Désinstaller le service (telnetd, rsh-server, rlogin, rexec) et administrer par SSH avec des clés ; " +
		"les mots de passe déjà utilisés par ce canal ont pu être lus sur le réseau : les changer.",
	"NETMAP-CLEARTEXT-FILE": "Remplacer FTP par SFTP (SSH) ou FTPS ; désactiver la connexion anonyme ; si le service n'est pas utilisé, le désinstaller.",
	"NETMAP-FILE-SHARING": "Ne publier les partages qu'au réseau interne qui en a besoin (pare-feu) ; désactiver SMBv1 et l'accès invité, exiger la signature SMB ; " +
		"pour NFS, restreindre /etc/exports aux clients autorisés avec root_squash ; fermer rpcbind s'il n'est pas utilisé.",
	"NETMAP-REMOTE-DESKTOP": "Ne pas exposer le bureau à distance directement : le placer derrière un VPN ou une passerelle avec double authentification ; " +
		"pour RDP, exiger NLA ; pour VNC, un mot de passe fort et le chiffrement par tunnel SSH ; fermer X11 au réseau (-nolisten tcp).",
	"NETMAP-DATABASE": "Faire écouter la base sur l'adresse locale ou le réseau applicatif seulement (bind-address, listen_addresses), " +
		"la filtrer au pare-feu, exiger des mots de passe forts et TLS ; supprimer les comptes sans mot de passe.",
	"NETMAP-REMOTE-EXEC": "Arrêter ce service ou le limiter strictement aux machines de confiance : distccd (--allow), Java RMI (pas d'exposition réseau), " +
		"AJP de Tomcat (désactiver le connecteur ou exiger le paramètre secret, Tomcat 9.0.31 ou plus).",
	"NETMAP-OPEN-SHELL": "Urgent : un interpréteur de commandes répond sans mot de passe. Isoler la machine du réseau, arrêter le processus qui écoute " +
		"(ss -ltnp), chercher comment il a été installé et considérer la machine comme compromise (réinstallation conseillée).",
	"NETMAP-KNOWN-BAD-VERSION": "Remplacer immédiatement cette version par une version saine du logiciel, depuis les dépôts officiels ; " +
		"considérer la machine comme potentiellement compromise et vérifier ses comptes et processus.",
	"NETMAP-END-OF-LIFE":   "Mettre à jour vers une branche maintenue (ou migrer le système qui l'embarque) : une version hors support ne reçoit plus de correctifs.",
	"NETMAP-CLEARTEXT-WEB": "Servir le site en HTTPS uniquement : rediriger HTTP vers HTTPS (301) et activer HSTS ; un certificat gratuit s'obtient par ACME.",
	"NETMAP-VERSION-DISCLOSED": "Masquer la version annoncée (Nginx : server_tokens off ; Apache : ServerTokens Prod et ServerSignature Off ; " +
		"SSH : DebianBanner no) et, surtout, tenir le logiciel à jour.",
	"NETMAP-CERTIFICATE": "Renouveler le certificat et automatiser son renouvellement (ACME) avec une alerte avant l'échéance.",
	"NETMAP-OLD-TLS":     "N'accepter que TLS 1.2 et 1.3 (Nginx : ssl_protocols TLSv1.2 TLSv1.3 ; Apache : SSLProtocol -all +TLSv1.2 +TLSv1.3).",
	// Vendor and national advisories, lifecycles (E5): the precise target
	// version and the advisory link are in the finding and its evidence.
	"ADVISORY-VENDOR": "Appliquer la mise à jour de l'éditeur indiquée par l'avis (version cible dans le constat, lien dans la preuve) ; " +
		"à défaut, appliquer le contournement publié et restreindre l'accès à l'interface concernée en attendant.",
	"ADVISORY-KEV": "Urgent : la faiblesse est exploitée activement (catalogue KEV de la CISA). Appliquer la version cible indiquée sans attendre, " +
		"isoler l'interface d'administration d'Internet et rechercher des traces de compromission sur l'équipement.",
	"ADVISORY-END-OF-LIFE":   "Planifier la migration vers la version supportée indiquée dans le constat : une version hors support ne reçoit plus de correctifs de sécurité.",
	"NETMAP-EXPOSED-SERVICE": "Vérifier que ce service doit être joignable depuis le réseau ; sinon le fermer ou le filtrer au pare-feu.",
}

const defaultRemediation = "Vérifier le constat au regard de la configuration, confirmer son exploitabilité dans le contexte, " +
	"appliquer le moindre privilège et la défense en profondeur, puis confirmer la correction par une contre-évaluation."

// Remediation returns the guidance for a rule, or a generic default.
func Remediation(rule string) string {
	if r, ok := remediationLibrary[rule]; ok {
		return r
	}
	return defaultRemediation
}
