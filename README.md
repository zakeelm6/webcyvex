# WebCyvex — recon web locale assistée par Ollama

  App locale (Flask + navigateur) qui génère les commandes de recon pour un
  challenge web CTF / bug bounty, les exécute **sur ton clic** (liste blanche +
  scope), et explique chaque étape via **Ollama en local**.

  ## Périmètre
  Cibles **autorisées uniquement** (CTF, labs, scope bug bounty). Le serveur
  n'écoute que sur **127.0.0.1**. Aucune commande n'est lancée automatiquement.

  ## Pré-requis (Kali)
  ```bash
  # Flask : déjà présent sur Kali ; sinon le lanceur crée un venv tout seul.
  sudo apt install -y python3-flask        # optionnel
  # Ollama (IA locale), si le service n'est pas déjà lancé :
  ollama serve &
  # L'application liste les modèles présents avec /api/models.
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
  (`--app`, sans onglets) ; et si Ollama manque, sur un **moteur déterministe** intégré.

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

  ## Deux natures de contenu (séparées visuellement)
  - **Sortie brute** (bordure verte) : le stdout/stderr réel de la commande.
  - **Analyse IA** (encadré pointillé + ✦) : l'interprétation générée par Ollama
    (à quoi ça sert, comment lire, quoi faire ensuite).

  ## Sécurité
  - Les commandes sont séparées avec `shlex` et lancées sans shell ; whitelist stricte dans `config.yaml`.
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

Pour `qwen2.5:7b`, prévoir environ **8 Go de RAM** (davantage pour un contexte long).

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

La CSP utilise un nonce distinct par requête; le style et le script inline présents dans le document portent ce nonce. Le contenu de sortie, les réponses IA et les champs du plan sont ajoutés à l'interface via `textContent`.

Tests : `pytest -q`.
