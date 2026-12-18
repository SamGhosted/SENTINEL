// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package codeaudit

import (
	"regexp"
	"strings"
)

// textRule is a rule on source lines, for the languages other than Go. A
// line matches when Sink matches and, if Taint is set, Taint matches the
// same line or a variable assigned from it earlier in the file.
type textRule struct {
	ID       string
	Langs    []string
	Category Category
	CWE      string
	Severity string
	Title    string
	Sink     *regexp.Regexp
	Taint    *regexp.Regexp
	Not      *regexp.Regexp // the line is safe when this matches
	Fix      string
}

func rx(s string) *regexp.Regexp { return regexp.MustCompile(s) }

// User-controlled input, per language family.
var (
	taintPy   = rx(`request\.(args|form|values|json|data|cookies|headers|GET|POST|files)|input\(|sys\.argv`)
	taintJS   = rx(`req\.(query|body|params|cookies|headers)|location\.(search|hash)|document\.URL|window\.name|ctx\.(query|request)`)
	taintPHP  = rx(`\$_(GET|POST|REQUEST|COOKIE|SERVER|FILES)`)
	taintJava = rx(`getParameter\(|getHeader\(|getQueryString\(|@RequestParam|@PathVariable|getInputStream\(`)
	taintCS   = rx(`Request\.(Query|Form|QueryString|Params|Headers|Cookies)|\[FromQuery\]|\[FromBody\]`)
)

var webLangs = []string{"javascript", "typescript"}

var textRules = []textRule{
	// Injection (SQL).
	{ID: "PY-SQLI", Langs: []string{"python"}, Category: CatInjection, CWE: "CWE-89", Severity: "high", Title: "Requête SQL construite avec une entrée utilisateur",
		Sink: rx(`\.(execute|executemany|raw)\(\s*(f["']|["'][^"']*["']\s*(%|\+|\.format))`), Fix: "Requête paramétrée : cursor.execute(\"... WHERE id = %s\", (valeur,))"},
	{ID: "JS-SQLI", Langs: webLangs, Category: CatInjection, CWE: "CWE-89", Severity: "high", Title: "Requête SQL construite avec une entrée utilisateur",
		Sink: rx("\\.(query|raw|execute)\\(\\s*(`[^`]*\\$\\{|(\"[^\"]*\"|'[^']*')\\s*\\+)"), Taint: taintJS,
		Fix: "Requête paramétrée : db.query(\"... WHERE id = ?\", [valeur]) ou les remplacements de l'ORM"},
	{ID: "PHP-SQLI", Langs: []string{"php"}, Category: CatInjection, CWE: "CWE-89", Severity: "critical", Title: "Requête SQL construite avec une entrée utilisateur",
		Sink: rx(`(mysqli_query|mysql_query|->query|pg_query|->exec)\s*\(`), Taint: taintPHP, Fix: "Requête préparée PDO : $st = $pdo->prepare('... WHERE id = ?'); $st->execute([$id]);"},
	{ID: "JAVA-SQLI", Langs: []string{"java"}, Category: CatInjection, CWE: "CWE-89", Severity: "high", Title: "Requête SQL concaténée",
		Sink: rx(`(executeQuery|executeUpdate|execute|createQuery|createNativeQuery|prepareStatement)\(\s*"[^"]*"\s*\+`), Fix: "PreparedStatement avec des paramètres « ? » et setString/setInt"},
	{ID: "CS-SQLI", Langs: []string{"csharp"}, Category: CatInjection, CWE: "CWE-89", Severity: "high", Title: "Requête SQL concaténée",
		Sink: rx(`(SqlCommand|ExecuteSqlRaw|FromSqlRaw|CommandText\s*=)\s*\(?\s*(\$"|"[^"]*"\s*\+)`), Fix: "SqlCommand avec Parameters.AddWithValue, ou FromSqlInterpolated"},
	// Injection (commands, code).
	{ID: "PY-CMDI", Langs: []string{"python"}, Category: CatInjection, CWE: "CWE-78", Severity: "critical", Title: "Commande système construite dynamiquement",
		Sink: rx(`(os\.system|os\.popen|subprocess\.(call|run|Popen|check_output)\([^)]*shell\s*=\s*True)`), Not: rx(`os\.system\(\s*["'][^"'+%{]*["']\s*\)`),
		Fix: "subprocess.run([\"prog\", arg], shell=False) avec une liste d'arguments"},
	{ID: "PY-EVAL", Langs: []string{"python"}, Category: CatInjection, CWE: "CWE-95", Severity: "high", Title: "Évaluation de code dynamique",
		Sink: rx(`\b(eval|exec)\(`), Taint: taintPy, Fix: "Ne pas évaluer d'entrée : ast.literal_eval pour des valeurs, ou une table de correspondance"},
	{ID: "JS-CMDI", Langs: webLangs, Category: CatInjection, CWE: "CWE-78", Severity: "critical", Title: "Commande système construite dynamiquement",
		Sink: rx("(child_process\\.)?\\b(exec|execSync)\\(\\s*(`[^`]*\\$\\{|[^)]*\\+)"), Fix: "execFile(\"prog\", [arg]) sans interpréteur de commandes"},
	{ID: "JS-EVAL", Langs: webLangs, Category: CatInjection, CWE: "CWE-95", Severity: "high", Title: "Évaluation de code dynamique",
		Sink: rx(`\b(eval|new Function|setTimeout|setInterval)\(\s*[^"'\x60\s(]`), Taint: taintJS, Fix: "Ne pas évaluer d'entrée utilisateur (JSON.parse pour des données)"},
	{ID: "JS-NOSQLI", Langs: webLangs, Category: CatInjection, CWE: "CWE-943", Severity: "high", Title: "Requête NoSQL construite avec une entrée utilisateur",
		Sink: rx(`\$where|\.(find|findOne|update|deleteMany)\(\s*\{[^}]*req\.(body|query)`), Fix: "Valider le type des champs (chaîne attendue) et interdire les opérateurs « $ » venant du client"},
	{ID: "PHP-CMDI", Langs: []string{"php"}, Category: CatInjection, CWE: "CWE-78", Severity: "critical", Title: "Commande système construite avec une entrée utilisateur",
		Sink: rx(`\b(system|exec|shell_exec|passthru|popen|proc_open)\s*\(|` + "`"), Taint: taintPHP, Fix: "escapeshellarg sur chaque argument, ou éviter l'appel système"},
	{ID: "PHP-EVAL", Langs: []string{"php"}, Category: CatInjection, CWE: "CWE-95", Severity: "critical", Title: "Évaluation de code avec une entrée utilisateur",
		Sink: rx(`\b(eval|assert|create_function|preg_replace\s*\([^,]*/e)`), Taint: taintPHP, Fix: "Supprimer l'évaluation ; utiliser une table de correspondance"},
	{ID: "PHP-INCLUDE", Langs: []string{"php"}, Category: CatPath, CWE: "CWE-98", Severity: "critical", Title: "Inclusion de fichier choisie par l'utilisateur",
		Sink: rx(`\b(include|require)(_once)?\s*\(?`), Taint: taintPHP, Fix: "Liste blanche des pages : $pages = ['accueil' => 'accueil.php']; include $pages[$p] ?? 'accueil.php';"},
	{ID: "JAVA-CMDI", Langs: []string{"java"}, Category: CatInjection, CWE: "CWE-78", Severity: "critical", Title: "Commande système construite dynamiquement",
		Sink: rx(`Runtime\.getRuntime\(\)\.exec\([^)]*\+|new ProcessBuilder\([^)]*\+`), Fix: "ProcessBuilder avec une liste d'arguments fixes et des valeurs validées"},
	{ID: "CS-CMDI", Langs: []string{"csharp"}, Category: CatInjection, CWE: "CWE-78", Severity: "critical", Title: "Commande système construite dynamiquement",
		Sink: rx(`Process\.Start\([^)]*(\+|\$")`), Fix: "ProcessStartInfo avec ArgumentList et des valeurs validées"},
	// XSS.
	{ID: "JS-XSS-DOM", Langs: webLangs, Category: CatXSS, CWE: "CWE-79", Severity: "high", Title: "Insertion de HTML non échappé dans la page",
		Sink: rx(`\.(innerHTML|outerHTML)\s*=|document\.write\(|insertAdjacentHTML\(|dangerouslySetInnerHTML|bypassSecurityTrust(Html|Script|Url|ResourceUrl)\(`), Not: rx(`innerHTML\s*=\s*["'\x60][^"'\x60$]*["'\x60]\s*;?\s*$`),
		Fix: "textContent au lieu de innerHTML, ou un assainisseur éprouvé (DOMPurify) ; ne pas contourner l'assainissement d'Angular"},
	{ID: "JS-XSS-REFLECT", Langs: webLangs, Category: CatXSS, CWE: "CWE-79", Severity: "high", Title: "Entrée utilisateur renvoyée dans la réponse HTML",
		Sink: rx(`res\.(send|write|end)\(`), Taint: taintJS, Not: rx(`res\.(send|write|end)\(\s*(JSON|escape|encode)`), Fix: "Échapper la valeur (moteur de gabarits avec échappement automatique) ou renvoyer du JSON"},
	{ID: "PHP-XSS", Langs: []string{"php"}, Category: CatXSS, CWE: "CWE-79", Severity: "high", Title: "Entrée utilisateur affichée sans échappement",
		Sink: rx(`\b(echo|print|printf)\b|<\?=`), Taint: taintPHP, Not: rx(`htmlspecialchars|htmlentities|intval|\(int\)`), Fix: "echo htmlspecialchars($v, ENT_QUOTES, 'UTF-8');"},
	{ID: "PY-XSS", Langs: []string{"python"}, Category: CatXSS, CWE: "CWE-79", Severity: "high", Title: "Échappement HTML désactivé",
		Sink: rx(`Markup\(|mark_safe\(|\|\s*safe\b|render_template_string\(|autoescape\s*=\s*False`), Fix: "Laisser l'échappement automatique du moteur de gabarits ; ne pas marquer une entrée comme sûre"},
	{ID: "JAVA-XSS", Langs: []string{"java"}, Category: CatXSS, CWE: "CWE-79", Severity: "high", Title: "Entrée utilisateur écrite dans la réponse",
		Sink: rx(`getWriter\(\)\.(print|println|write)\(`), Taint: taintJava, Fix: "Encoder la sortie (OWASP Java Encoder : Encode.forHtml)"},
	{ID: "CS-XSS", Langs: []string{"csharp"}, Category: CatXSS, CWE: "CWE-79", Severity: "high", Title: "HTML non échappé",
		Sink: rx(`Html\.Raw\(|new HtmlString\(|Response\.Write\(`), Fix: "Laisser Razor échapper la valeur ; HtmlEncoder pour une sortie manuelle"},
	// Deserialization.
	{ID: "PY-DESER", Langs: []string{"python"}, Category: CatDeserialize, CWE: "CWE-502", Severity: "high", Title: "Désérialisation de données non fiables",
		Sink: rx(`pickle\.loads?\(|cPickle\.loads?\(|yaml\.load\(|marshal\.loads\(|shelve\.open\(`), Not: rx(`Loader\s*=\s*(yaml\.)?(Safe|CSafe)Loader|safe_load`),
		Fix: "json pour les échanges ; yaml.safe_load ; ne jamais désérialiser avec pickle une donnée reçue"},
	{ID: "JS-DESER", Langs: webLangs, Category: CatDeserialize, CWE: "CWE-502", Severity: "high", Title: "Désérialisation de données non fiables",
		Sink: rx(`(node-serialize|serialize-javascript|funcster)['"]|\.unserialize\(|yaml\.load\(`), Not: rx(`yaml\.load\([^)]*JSON_SCHEMA`), Fix: "JSON.parse ; js-yaml load avec le schéma par défaut sans types JavaScript"},
	{ID: "PHP-DESER", Langs: []string{"php"}, Category: CatDeserialize, CWE: "CWE-502", Severity: "high", Title: "Désérialisation de données non fiables",
		Sink: rx(`\bunserialize\s*\(`), Not: rx(`allowed_classes'\s*=>\s*false`), Fix: "json_decode, ou unserialize($v, ['allowed_classes' => false])"},
	{ID: "JAVA-DESER", Langs: []string{"java"}, Category: CatDeserialize, CWE: "CWE-502", Severity: "high", Title: "Désérialisation Java native",
		Sink: rx(`new ObjectInputStream\(|XMLDecoder\(|enableDefaultTyping\(|new XStream\(`), Fix: "Format de données (JSON) ; sinon un filtre ObjectInputFilter en liste blanche"},
	{ID: "CS-DESER", Langs: []string{"csharp"}, Category: CatDeserialize, CWE: "CWE-502", Severity: "high", Title: "Désérialisation .NET dangereuse",
		Sink: rx(`BinaryFormatter|NetDataContractSerializer|LosFormatter|SoapFormatter|TypeNameHandling\s*=\s*TypeNameHandling\.(All|Auto|Objects)`), Fix: "System.Text.Json ; TypeNameHandling.None"},
	// Paths.
	{ID: "PY-PATH", Langs: []string{"python"}, Category: CatPath, CWE: "CWE-22", Severity: "high", Title: "Chemin de fichier choisi par l'utilisateur",
		Sink: rx(`\b(open|send_file|os\.path\.join)\(`), Taint: taintPy, Not: rx(`secure_filename|send_from_directory`), Fix: "werkzeug.utils.secure_filename, puis vérifier que le chemin résolu reste sous le répertoire prévu"},
	{ID: "JS-PATH", Langs: webLangs, Category: CatPath, CWE: "CWE-22", Severity: "high", Title: "Chemin de fichier choisi par l'utilisateur",
		Sink: rx(`(readFile|readFileSync|createReadStream|sendFile|res\.download|path\.join|path\.resolve)\(`), Taint: taintJS,
		Fix: "path.basename sur l'entrée, puis vérifier que path.resolve(base, nom) commence par base"},
	{ID: "JAVA-PATH", Langs: []string{"java"}, Category: CatPath, CWE: "CWE-22", Severity: "high", Title: "Chemin de fichier choisi par l'utilisateur",
		Sink: rx(`new File(InputStream|OutputStream)?\(|Paths\.get\(|Files\.(read|write|newInputStream)`), Taint: taintJava, Fix: "normalize() puis startsWith(base) avant d'ouvrir le fichier"},
	// Redirects, SSRF.
	{ID: "JS-REDIRECT", Langs: webLangs, Category: CatRedirect, CWE: "CWE-601", Severity: "medium", Title: "Redirection vers une adresse choisie par l'utilisateur",
		Sink: rx(`res\.redirect\(|location\.(href|assign|replace)\s*[=(]`), Taint: taintJS, Fix: "N'accepter que des chemins relatifs connus (liste blanche)"},
	{ID: "PHP-REDIRECT", Langs: []string{"php"}, Category: CatRedirect, CWE: "CWE-601", Severity: "medium", Title: "Redirection vers une adresse choisie par l'utilisateur",
		Sink: rx(`header\s*\(\s*["']Location:`), Taint: taintPHP, Fix: "Liste blanche des destinations"},
	{ID: "PY-REDIRECT", Langs: []string{"python"}, Category: CatRedirect, CWE: "CWE-601", Severity: "medium", Title: "Redirection vers une adresse choisie par l'utilisateur",
		Sink: rx(`redirect\(`), Taint: taintPy, Fix: "url_has_allowed_host_and_scheme (Django) ou une liste blanche"},
	{ID: "PY-SSRF", Langs: []string{"python"}, Category: CatSSRF, CWE: "CWE-918", Severity: "high", Title: "Requête serveur vers une adresse choisie par l'utilisateur",
		Sink: rx(`(requests\.(get|post|put|request)|urlopen|httpx\.(get|post))\(`), Taint: taintPy, Fix: "Liste blanche des hôtes ; refuser les adresses internes après résolution"},
	{ID: "JS-SSRF", Langs: webLangs, Category: CatSSRF, CWE: "CWE-918", Severity: "high", Title: "Requête serveur vers une adresse choisie par l'utilisateur",
		Sink: rx(`(fetch|axios\.(get|post)|axios|request|needle\.get|http\.get|got)\(`), Taint: rx(`req\.(query|body|params)`), Fix: "Liste blanche des hôtes ; refuser les adresses internes après résolution"},
	{ID: "PHP-SSRF", Langs: []string{"php"}, Category: CatSSRF, CWE: "CWE-918", Severity: "high", Title: "Requête serveur vers une adresse choisie par l'utilisateur",
		Sink: rx(`(file_get_contents|curl_setopt\([^,]*CURLOPT_URL|fopen)\s*\(?`), Taint: taintPHP, Fix: "Liste blanche des hôtes et des schémas (https seulement)"},
	// Access control.
	{ID: "JS-JWT-NOVERIFY", Langs: webLangs, Category: CatAccess, CWE: "CWE-347", Severity: "critical", Title: "Jeton JWT lu sans vérification de signature",
		Sink: rx(`jwt\.decode\(|algorithms\s*:\s*\[[^\]]*["']none["']|ignoreExpiration\s*:\s*true`), Fix: "jwt.verify(jeton, clé, { algorithms: ['RS256'] })"},
	{ID: "PY-JWT-NOVERIFY", Langs: []string{"python"}, Category: CatAccess, CWE: "CWE-347", Severity: "critical", Title: "Jeton JWT lu sans vérification de signature",
		Sink: rx(`verify_signature["']?\s*:\s*False|jwt\.decode\([^)]*verify\s*=\s*False|algorithms\s*=\s*\[[^\]]*["']none["']`), Fix: "jwt.decode(jeton, clé, algorithms=[\"RS256\"])"},
	{ID: "PY-DEBUG", Langs: []string{"python"}, Category: CatAccess, CWE: "CWE-489", Severity: "high", Title: "Mode débogage actif",
		Sink: rx(`\.run\([^)]*debug\s*=\s*True|^\s*DEBUG\s*=\s*True`), Fix: "debug=False en production ; configuration par variable d'environnement"},
	{ID: "JS-CORS-ANY", Langs: webLangs, Category: CatAccess, CWE: "CWE-942", Severity: "medium", Title: "CORS ouvert à toutes les origines avec identifiants",
		Sink: rx(`origin\s*:\s*(true|["']\*["'])|Access-Control-Allow-Origin["']?\s*,\s*["']\*`), Fix: "Liste explicite des origines autorisées"},
	{ID: "JAVA-CSRF-OFF", Langs: []string{"java"}, Category: CatAccess, CWE: "CWE-352", Severity: "medium", Title: "Protection CSRF désactivée",
		Sink: rx(`csrf\(\)\.disable\(\)|csrf\(AbstractHttpConfigurer::disable\)`), Fix: "Garder la protection CSRF pour les sessions par cookie"},
	{ID: "CS-AUTH-ANON", Langs: []string{"csharp"}, Category: CatAccess, CWE: "CWE-862", Severity: "low", Title: "Point d'accès ouvert sans authentification (à vérifier)",
		Sink: rx(`\[AllowAnonymous\]`), Fix: "Vérifier que ce point d'accès doit être public ; sinon [Authorize]"},
	// Cryptography.
	{ID: "CRYPTO-WEAK-HASH", Langs: []string{"python", "javascript", "typescript", "php", "java", "csharp"}, Category: CatCrypto, CWE: "CWE-328", Severity: "medium", Title: "Algorithme d'empreinte faible (MD5 ou SHA-1)",
		Sink: rx(`(?i)hashlib\.(md5|sha1)\(|createHash\(\s*["'](md5|sha1)["']|\bmd5\s*\(|\bsha1\s*\(|MessageDigest\.getInstance\(\s*"(MD5|SHA-?1)"|\b(MD5|SHA1)\.Create\(|(MD5|SHA1)CryptoServiceProvider`),
		Not:  rx(`usedforsecurity\s*=\s*False`), Fix: "SHA-256 pour l'intégrité ; Argon2id, bcrypt ou scrypt pour les mots de passe"},
	{ID: "CRYPTO-WEAK-CIPHER", Langs: []string{"python", "javascript", "typescript", "php", "java", "csharp"}, Category: CatCrypto, CWE: "CWE-327", Severity: "high", Title: "Chiffrement faible (DES, 3DES, RC4, Blowfish) ou mode ECB",
		Sink: rx(`(?i)["'](des|des-ede3|des-ede3-cbc|rc4|bf-cbc|aes-\d+-ecb)["']|Cipher\.getInstance\(\s*"(DES|DESede|RC4|AES)(/ECB[^"]*)?"|AES\.MODE_ECB|DES\.new\(|ARC4\.new\(|\bDES(CryptoServiceProvider)?\.Create|TripleDES|CipherMode\.ECB|MCRYPT_`),
		Fix:  "AES-GCM ou ChaCha20-Poly1305 par une bibliothèque reconnue"},
	{ID: "CRYPTO-RANDOM", Langs: []string{"python", "javascript", "typescript", "php", "java", "csharp"}, Category: CatCrypto, CWE: "CWE-338", Severity: "medium", Title: "Aléa non cryptographique pour une valeur de sécurité",
		Sink: rx(`(?i)(token|secret|password|passwd|nonce|salt|session|otp|key|iv)\w*\s*[:=][^;\n]*(Math\.random\(|random\.(random|randint|choice)\(|\brand\(|mt_rand\(|new Random\(|uniqid\()`),
		Fix:  "secrets (Python), crypto.randomBytes / crypto.getRandomValues (JS), random_bytes (PHP), SecureRandom (Java), RandomNumberGenerator (.NET)"},
	{ID: "CRYPTO-STATIC-IV", Langs: []string{"python", "javascript", "typescript", "php", "java", "csharp"}, Category: CatCrypto, CWE: "CWE-329", Severity: "high", Title: "Vecteur d'initialisation fixe",
		Sink: rx(`(?i)\biv\s*[:=]\s*(b?["'][^"']{8,}["']|Buffer\.from\(\s*["']|new byte\[\]\s*\{|new IvParameterSpec\(\s*"|bytes\(\s*16\s*\)|Buffer\.alloc\(\s*16\s*\))`),
		Fix:  "Un IV aléatoire neuf à chaque chiffrement, transmis avec le message"},
	{ID: "PQ-NOT-AGILE", Langs: []string{"python", "javascript", "typescript", "php", "java", "csharp"}, Category: CatCrypto, CWE: "CWE-327", Severity: "low", Title: "Clé RSA ou à courbe elliptique générée sans équivalent post-quantique",
		Sink: rx(`(?i)rsa\.generate_private_key|ec\.generate_private_key|generateKeyPair(Sync)?\(\s*["'](rsa|ec|x25519)["']|KeyPairGenerator\.getInstance\(\s*"(RSA|EC|DH)"|openssl_pkey_new|RSA\.Create\(|ECDiffieHellman\.Create\(|ECDsa\.Create\(`),
		Not:  rx(`(?i)ml-?kem|ml-?dsa|kyber|dilithium`), Fix: "Prévoir l'hybride : ML-KEM (FIPS 203) avec X25519 pour l'échange de clés, ML-DSA (FIPS 204) avec Ed25519 pour les signatures ; lire l'algorithme depuis la configuration (agilité)"},
	{ID: "TLS-NOVERIFY", Langs: []string{"python", "javascript", "typescript", "php", "java", "csharp"}, Category: CatCrypto, CWE: "CWE-295", Severity: "high", Title: "Vérification du certificat TLS désactivée",
		Sink: rx(`verify\s*=\s*False|rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["']?0|CURLOPT_SSL_VERIFYPEER\s*,\s*(false|0)|ServerCertificateValidationCallback\s*=|ServerCertificateCustomValidationCallback\s*=\s*\([^)]*\)\s*=>\s*true|TrustAllCerts|ALLOW_ALL_HOSTNAME_VERIFIER|ssl\._create_unverified_context`),
		Fix:  "Laisser la vérification active ; ajouter l'autorité interne au magasin de confiance si besoin"},
}

func (r textRule) applies(lang string) bool {
	for _, l := range r.Langs {
		if l == lang {
			return true
		}
	}
	return false
}

// assign finds "name = <expr>" (any of the languages reviewed).
var assign = rx(`(?:^|[\s;(])(?:var\s+|let\s+|const\s+|my\s+|String\s+|string\s+)?(\$?[A-Za-z_][A-Za-z0-9_]*)\s*=[^=]`)

// scanText applies the text rules to a file. Taint follows one level of
// assignment: a variable set from user input earlier in the file carries
// it, and the path records both lines.
func scanText(f File) []Issue {
	lines := strings.Split(string(f.Data), "\n")
	var out []Issue
	tainted := map[string]int{} // variable -> line where it got user input
	var taint *regexp.Regexp
	switch f.Lang {
	case "python":
		taint = taintPy
	case "javascript", "typescript":
		taint = taintJS
	case "php":
		taint = taintPHP
	case "java":
		taint = taintJava
	case "csharp":
		taint = taintCS
	}
	for i, ln := range lines {
		if len(ln) > 4000 { // minified code: skip the line
			continue
		}
		if taint != nil && taint.MatchString(ln) {
			if m := assign.FindStringSubmatch(ln); m != nil {
				tainted[m[1]] = i + 1
			}
		}
		for _, r := range textRules {
			if !r.applies(f.Lang) || !r.Sink.MatchString(ln) || (r.Not != nil && r.Not.MatchString(ln)) {
				continue
			}
			var path []Step
			if r.Taint != nil && !r.Taint.MatchString(ln) {
				from := 0
				for v, at := range tainted {
					if at < i+1 && containsWord(ln, v) {
						from = at
						break
					}
				}
				if from == 0 {
					continue
				}
				path = []Step{{File: f.Path, Line: from, What: "entrée utilisateur : " + snippet(f.Data, from)}, {File: f.Path, Line: i + 1, What: "utilisation"}}
			}
			out = append(out, Issue{ID: issueID(r.ID, f.Path, ln), Rule: r.ID, Category: r.Category, CWE: r.CWE, Severity: r.Severity, Title: r.Title,
				File: f.Path, Line: i + 1, Snippet: snippet(f.Data, i+1), Path: path, Fix: r.Fix, Source: "ghost"})
		}
	}
	return out
}

func containsWord(s, w string) bool {
	for i := 0; ; {
		j := strings.Index(s[i:], w)
		if j < 0 {
			return false
		}
		j += i
		before := j == 0 || !isIdent(s[j-1])
		after := j+len(w) >= len(s) || !isIdent(s[j+len(w)])
		if before && after {
			return true
		}
		i = j + 1
	}
}

func isIdent(c byte) bool {
	return c == '_' || c == '$' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}
