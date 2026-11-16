#!/usr/bin/env bash
# Lance WebCyvex dans une fenêtre native ou un navigateur local.
set -euo pipefail
cd "$(dirname "$(readlink -f "$0")")" || exit 1
PORT="${WEBCYVEX_PORT:-8799}"
URL="http://127.0.0.1:${PORT}"

# Garder les dépendances de l'application isolées si Flask/PyYAML système manquent.
PY=python3
if ! python3 -c "import flask, yaml" 2>/dev/null; then
  [ -d venv ] || python3 -m venv venv
  ./venv/bin/pip -q install -r requirements.txt >/dev/null 2>&1 || { echo "[!] Échec installation dépendances Python." >&2; exit 1; }
  PY=./venv/bin/python
fi

# pywebview, puis repli navigateur si son import ou son démarrage échoue.
if "$PY" -c "import webview" 2>/dev/null; then
  if "$PY" desktop.py; then exit 0; else echo "[!] pywebview a échoué; tentative navigateur." >&2; fi
else
  echo "[*] pywebview indisponible. Pour l'installer: sudo apt install python3-webview gir1.2-webkit2-4.1"
fi

SRV=""
cleanup() {
  if [[ -n "$SRV" ]] && kill -0 "$SRV" 2>/dev/null; then
    kill "$SRV" 2>/dev/null || true
    wait "$SRV" 2>/dev/null || true
  fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
if ! "$PY" -c 'import socket, sys; probe=socket.socket(); probe.bind(("127.0.0.1", int(sys.argv[1]))); probe.close()' "$PORT" 2>/dev/null; then
  echo "[!] Port ${PORT} déjà occupé ou indisponible sur 127.0.0.1." >&2
  exit 1
fi
"$PY" app.py & SRV=$!
READY=0
for _ in $(seq 1 40); do
  if curl --connect-timeout 1 --max-time 2 -fsS "$URL/" -o /dev/null 2>/dev/null; then READY=1; break; fi
  if ! kill -0 "$SRV" 2>/dev/null; then echo "[!] Le serveur Flask s'est arrêté au démarrage." >&2; exit 1; fi
  sleep 0.3
done
if [[ "$READY" != 1 ]]; then echo "[!] Flask n'a pas répondu à $URL après 12 s." >&2; exit 1; fi

OPENED=0
for B in chromium chromium-browser google-chrome google-chrome-stable brave-browser; do
  if command -v "$B" >/dev/null 2>&1; then
    if "$B" --app="$URL" --class=WebCyvex --no-first-run --no-default-browser-check \
       --window-size=1120,840 --user-data-dir="${HOME:?}/.config/webcyvex-win"; then
      OPENED=1; break
    else
      echo "[!] $B --app a échoué; essai du navigateur suivant." >&2
    fi
  fi
done
if [[ "$OPENED" != 1 ]]; then
  if command -v xdg-open >/dev/null 2>&1 && xdg-open "$URL"; then
    echo "[*] WebCyvex ouvert dans le navigateur par défaut. Ctrl+C pour arrêter le serveur."
    wait "$SRV"
  else
    echo "[!] Aucun navigateur n'a pu ouvrir $URL." >&2
    exit 1
  fi
fi
