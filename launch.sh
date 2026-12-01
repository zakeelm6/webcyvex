#!/usr/bin/env bash
# Lance WebCyvex : serveur Flask en ARRIÈRE-PLAN détaché (survit à la fermeture
# du terminal et de la fenêtre), puis ouvre la fenêtre (native ou navigateur).
set -uo pipefail
cd "$(dirname "$(readlink -f "$0")")" || exit 1
PORT="${WEBCYVEX_PORT:-8799}"
URL="http://127.0.0.1:${PORT}"

PY=python3
if ! python3 -c "import flask, yaml; from Crypto.Cipher import AES" 2>/dev/null; then
  [ -d venv ] || python3 -m venv venv
  ./venv/bin/pip -q install -r requirements.txt >/dev/null 2>&1 || { echo "[!] Échec installation des dépendances." >&2; exit 1; }
  PY=./venv/bin/python
fi

ready(){ curl -fsS --connect-timeout 1 --max-time 2 "$URL/" 2>/dev/null | grep -q '<title>WebCyvex</title>'; }

# --- Serveur en arrière-plan détaché (ne meurt pas si on ferme la fenêtre) ---
if ready; then
  echo "[*] Serveur déjà actif sur $URL."
else
  if ! "$PY" -c 'import socket, sys; probe=socket.socket(); probe.bind(("127.0.0.1", int(sys.argv[1]))); probe.close()' "$PORT" 2>/dev/null; then
    echo "[!] Port ${PORT} déjà occupé ou indisponible sur 127.0.0.1." >&2
    exit 1
  fi
  setsid "$PY" app.py >/tmp/webcyvex.log 2>&1 < /dev/null &
  for _ in $(seq 1 40); do ready && break; sleep 0.3; done
  if ! ready; then
    echo "[!] Le serveur n'a pas démarré. Dernières lignes du log :" >&2
    tail -n 8 /tmp/webcyvex.log >&2
    exit 1
  fi
  echo "[*] Serveur démarré en arrière-plan ($URL) — log: /tmp/webcyvex.log"
fi

# --- Fenêtre : native (pywebview) sinon navigateur ---
open_browser(){
  for B in chromium chromium-browser google-chrome google-chrome-stable brave-browser; do
    if command -v "$B" >/dev/null 2>&1; then "$B" --app="$URL" --class=WebCyvex --no-first-run --no-default-browser-check >/dev/null 2>&1 & return 0; fi
  done
  command -v xdg-open >/dev/null 2>&1 && { xdg-open "$URL" >/dev/null 2>&1 & return 0; }
  return 1
}
echo "[*] Ouverture de WebCyvex…"
if "$PY" -c "import webview" 2>/dev/null; then
  "$PY" -c "import webview; webview.create_window('WebCyvex','$URL',width=1160,height=870,min_size=(900,640)); webview.start()" 2>/dev/null \
    || { echo "[!] Fenêtre native KO, ouverture navigateur." >&2; open_browser || true; }
else
  open_browser || echo "[!] Aucun navigateur trouvé — ouvre $URL à la main." >&2
fi
echo "[*] WebCyvex tourne. Le serveur RESTE en arrière-plan."
echo "    Pour l'arrêter :  fuser -k ${PORT}/tcp"
