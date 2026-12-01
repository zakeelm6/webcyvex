# WebCyvex — recon web locale (déterministe, sans IA)

## Démarrage rapide

```bash
git clone https://github.com/zakeelm6/webcyvex.git
cd webcyvex
./setup.sh          # installe les outils de recon + dépendances Python, crée scope.yaml
# déclare tes cibles AUTORISÉES dans scope.yaml, puis :
./launch.sh         # démarre le serveur local + ouvre la fenêtre
```

Déjà configuré ? Un seul fichier suffit : **`./launch.sh`** (il crée le venv et installe
Flask/PyYAML/PyCryptodome automatiquement). Port par défaut **8799**.


  App locale (Flask + navigateur) qui génère les commandes de recon pour un
  challenge web CTF / bug bounty, et les exécute **sur ton clic** (liste blanche +
  scope). Entièrement déterministe : aucune IA, aucun appel à un modèle.

  ## Périmètre
  Cibles **autorisées uniquement** (CTF, labs, scope bug bounty). Le serveur
  n'écoute que sur **127.0.0.1**. Aucune commande n'est lancée automatiquement.

  ## Pré-requis (Kali)
  ```bash
  # Flask : déjà présent sur Kali ; sinon le lanceur crée un venv tout seul.
  sudo apt install -y python3-flask        # optionnel
  # Outils de recon (selon besoin) :
  sudo apt install -y nmap whatweb curl ffuf gobuster nuclei sqlmap wpscan dnsutils seclists
  ```

  ## Fenêtre NATIVE (recommandé — pas un navigateur)
  Pour que WebCyvex s'ouvre comme une **vraie fenêtre d'application** (WebKit natif,
  aucun onglet ni barre d'adresse), installe une fois :
  ```bash
  sudo apt install -y python3-webview gir1.2-webkit2-4.1
  ```
  Ensuite `./launch.sh` ouvre directement la fenêtre native.
  Si `python3-webview` est absent, l'app bascule sur une **fenêtre application Chrome**
  (`--app`, sans onglets).

  ## Lancer
  ```bash
  ./launch.sh
  ```

  ## Installer le double-clic
  ```bash
  cp WebCyvex.desktop ~/.local/share/applications/
  cp WebCyvex.desktop ~/Desktop/ 2>/dev/null; chmod +x ~/Desktop/WebCyvex.desktop
  gio set ~/Desktop/WebCyvex.desktop metadata::trusted true 2>/dev/null
  ```
  Puis double-clique l'icône **WebCyvex** (bureau ou menu).

  ## Pages
  1. **Reconnaissance** : cible → infos à collecter + commandes (cartes
    copier/exécuter, groupées par phase).
  2. **Étapes suivantes** : colle tes résultats → commandes ciblées +
    vulnérabilités probables.
  3. **Méthodologie** : checklist des classes de vulns web + payload de départ.
  4. **Crypto** : Base64/hex, ASCII décimal, UUencode, César, XOR, SHA-256/MD5, RSA brut (p, q, e), AES-ECB/CBC en chiffrement et déchiffrement.
  5. **Proxy** : capture mitmproxy, filtre des flux, consultation requête/réponse, effacement de l'historique.

Les transformations classiques, SHA-256 et RSA s'exécutent dans le navigateur. MD5/AES utilisent
PyCryptodome via le serveur local; `launch.sh` installe cette dépendance dans son venv si elle manque.
RSA est implémenté sans padding uniquement pour les exercices CTF; ne l'utilise pas pour protéger des données réelles.

  ## Sortie des commandes
  - **Sortie brute** (bordure verte) : le stdout/stderr réel de la commande.

  ## Sécurité
  - Les commandes sont analysées avec `shlex` et lancées avec `shell=False`.
  - Avec `unrestricted: true`, les binaires non catalogués sont autorisés; les outils catalogués
    conservent leur validation, leurs flags et leurs limites. Avec `false`, seuls les outils catalogués passent.
  - Toute cible reconnue est refusée si elle est absente du scope ou si sa résolution DNS échoue.
  - L'autorisation automatique d'une cible dans l'interface est désactivée par défaut; le bouton
    **Autoriser la cible** ajoute explicitement le domaine et ses IP résolues au scope local.
  - Le Repeater respecte le scope sans auto-ajouter l'hôte; la validation TLS est activée par défaut, avec une option explicite pour les certificats de lab auto-signés.
  - Le proxy écoute sur loopback, protège le journal avec les permissions `0600` et limite la capture à 2 000 flux par démarrage.
  - En mode permissif, la denylist bloque les exécutables destructifs directs connus; ce mode n'est pas un bac à sable système pour un binaire tiers.
  - Le scope est configuré dans `scope.yaml` ; DNS vérifié avant exécution, toutes les IP doivent être dans le scope.
  - Port par défaut : **8799**. Changer avec `WEBCYVEX_PORT=8800 ./launch.sh`.
  - Le fichier `config.yaml` (binaire, flags, timeouts, limites) et `scope.yaml` sont à la racine de l'application.
  - Audit JSONL dans `audit.jsonl`; sorties dans `webcyvex_results/`.
  - Une charge dépassant `max_without_confirm` dans `config.yaml` réclame confirmation dans l'interface; les plafonds `max_confirmed` restent imposés.

## Sécurité et installation

N'effectue des tests que sur des systèmes pour lesquels tu as une autorisation explicite. La responsabilité légale de définir un scope valide incombe à l'utilisateur.

Avant de lancer, ajoute tes cibles autorisées dans `scope.yaml`, par exemple :

```yaml
domains: ["example.test"]
ips: ["192.0.2.10"]
cidrs: ["192.0.2.0/24"]
```

Les ranges privés et link-local sont refusés tant qu'ils ne sont pas déclarés explicitement.

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
./launch.sh
```


Le lanceur préfère `pywebview` disponible dans le Python système; Flask et PyYAML peuvent rester dans le venv. En cas d'échec de pywebview/WebKit, il essaie Chrome/Chromium `--app`, puis `xdg-open`.

Le contrôle DNS vérifie toutes les adresses résolues, puis re-résout juste avant lancement et refuse tout changement. Les outils marqués « pin » utilisent aussi l'adresse contrôlée. Les commandes HTTPS de ffuf, Gobuster et sqlmap, et les outils sans pin, conservent la courte fenêtre résiduelle entre la dernière résolution et leur résolution interne.

| Outil | Pinning vérifié | Méthode / limite |
|---|---|---|
| curl | Oui | `curl --help all` expose `--resolve`; utilisé pour les URL HTTP/HTTPS. `-L` reste refusé, donc pas de redirection suivie. |
| nmap | Oui | La cible DNS est remplacée par les IP littérales validées. |
| ffuf | Oui, HTTP | `ffuf -h` expose `-H`; URL convertie vers IP et `Host` conservé. HTTPS reste en re-résolution. `-r` n'est pas autorisé. |
| gobuster | Oui, HTTP | `gobuster help dir` expose `-H`; URL convertie vers IP et `Host` conservé. HTTPS reste en re-résolution; `--follow-redirect` est refusé (défaut false). |
| sqlmap | Oui, HTTP | `sqlmap -hh` expose `--host` et `--ignore-redirects`; URL convertie vers IP, Host conservé et redirections ignorées. HTTPS reste en re-résolution. |
| nuclei | Non vérifié | Binaire absent dans l'environnement audité; re-résolution avant exécution. |
| wpscan | Non | `wpscan --help` s'arrête car sa base locale n'est pas accessible en écriture; re-résolution avant exécution. |
| whatweb, subfinder, dig | Non implémenté | Pas de méthode de pinning établie dans cette vérification; re-résolution avant exécution. |

La CSP utilise un nonce distinct par requête; le style et le script inline présents dans le document portent ce nonce. Le contenu de sortie et les champs du plan sont ajoutés à l'interface via `textContent`.

Tests : `pytest -q`.
