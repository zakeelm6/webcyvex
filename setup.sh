#!/usr/bin/env bash
# =============================================================================
#  setup.sh - Installation en une commande de WebCyvex (Kali / Debian)
#
#  Installe les outils de recon + les dependances Python, prepare scope.yaml,
#  puis affiche comment lancer. Idempotent : relançable sans risque.
#
#  Usage :
#     ./setup.sh          # installe tout (demande sudo pour apt)
#     ./setup.sh --no-apt # saute l'installation apt (si deja fait)
# =============================================================================
set -uo pipefail
cd "$(dirname "$(readlink -f "$0")")" || exit 1

GREEN=$'\e[32m'; YEL=$'\e[33m'; RED=$'\e[31m'; BOLD=$'\e[1m'; NC=$'\e[0m'
info(){ printf '%s[*]%s %s\n' "$GREEN" "$NC" "$*"; }
warn(){ printf '%s[!]%s %s\n' "$YEL" "$NC" "$*"; }

DO_APT=1; [ "${1:-}" = "--no-apt" ] && DO_APT=0

# --- 1) Outils de recon (apt) ---
if [ "$DO_APT" -eq 1 ] && command -v apt >/dev/null 2>&1; then
  info "Installation des outils de recon (sudo requis)…"
  sudo apt update -y
  # Installe ce qui est dispo ; n'echoue pas si un paquet manque dans le depot.
  for p in nmap whatweb curl ffuf gobuster nuclei sqlmap wpscan dnsutils seclists \
           python3 python3-venv python3-webview gir1.2-webkit2-4.1; do
    sudo apt install -y "$p" 2>/dev/null && info "ok: $p" || warn "ignore (indisponible): $p"
  done
else
  warn "Etape apt sautee."
fi

# --- 2) scope.yaml (cibles autorisees) ---
if [ ! -f scope.yaml ]; then
  if [ -f scope.example.yaml ]; then
    cp scope.example.yaml scope.yaml
    info "scope.yaml cree depuis scope.example.yaml -> declare tes cibles autorisees dedans."
  else
    printf 'domains: []\nips: []\ncidrs: []\n' > scope.yaml
    info "scope.yaml vide cree -> declare tes cibles autorisees dedans."
  fi
else
  info "scope.yaml deja present (laisse tel quel)."
fi

# --- 3) Dependances Python (venv) ---
info "Preparation de l'environnement Python…"
if ! python3 -c "import flask, yaml; from Crypto.Cipher import AES" 2>/dev/null; then
  [ -d venv ] || python3 -m venv venv
  ./venv/bin/pip -q install --upgrade pip >/dev/null 2>&1 || true
  if ./venv/bin/pip -q install -r requirements.txt; then
    info "dependances Python installees dans venv/."
  else
    warn "echec pip : installe manuellement 'pip install -r requirements.txt'."
  fi
else
  info "Flask/PyYAML/PyCryptodome deja disponibles."
fi

# --- 4) Rendre les scripts executables ---
chmod +x launch.sh setup.sh 2>/dev/null || true

echo
printf '%s==> WebCyvex pret.%s\n' "$BOLD$GREEN" "$NC"
echo   "   1) Declare tes cibles AUTORISEES dans : scope.yaml"
echo   "   2) Lance :  ./launch.sh"
echo   "   (port par defaut 8799 ; changer avec WEBCYVEX_PORT=8800 ./launch.sh)"
printf '%s   Rappel scope : cibles autorisees uniquement (CTF / lab / bug bounty).%s\n' "$YEL" "$NC"
