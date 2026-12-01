#!/usr/bin/env python3
"""WebCyvex: assistant local de recon, avec exécution contrôlée et manuelle."""
import base64
import ipaddress
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import shutil
import signal
import socket
import subprocess
import time
import http.client
import ssl
import urllib.request
from datetime import datetime, timezone
from urllib.parse import urlsplit, urljoin, unquote

import yaml
from flask import Flask, abort, g, jsonify, request

HOST = "127.0.0.1"
PORT = int(os.environ.get("WEBCYVEX_PORT", "8799"))
HERE = os.path.dirname(os.path.abspath(__file__))
RESULTS_DIR = os.path.join(HERE, "webcyvex_results")
AUDIT_PATH = os.path.join(HERE, "audit.jsonl")
MAX_OUTPUT = int(os.environ.get("WEBCYVEX_MAX_OUTPUT", "20000"))
TOKEN = secrets.token_urlsafe(32)
os.makedirs(RESULTS_DIR, exist_ok=True)
app = Flask(__name__, static_folder="static", static_url_path="/static")
app.config["MAX_CONTENT_LENGTH"] = 1024 * 1024


def load_config():
    with open(os.path.join(HERE, "config.yaml"), encoding="utf-8") as f:
        cfg = yaml.safe_load(f) or {}
    with open(os.path.join(HERE, "scope.yaml"), encoding="utf-8") as f:
        scope = yaml.safe_load(f) or {}
    return cfg, scope


CONFIG, SCOPE = load_config()
TOOLS = CONFIG.get("tools", {})
ALIASES = CONFIG.get("aliases", {}) or {}   # nom -> chemin réel (mode unrestricted)
MAX_OUTPUT = int(os.environ.get("WEBCYVEX_MAX_OUTPUT", CONFIG.get("max_output", MAX_OUTPUT)))

# Binaires refusés même en mode "unrestricted" : ils détruisent/modifient le
# système, pas la cible. (shell=False empêche déjà l'injection ; ceci couvre
# l'exécution directe d'un outil destructeur.)
DESTRUCTIVE = {
    "rm", "rmdir", "dd", "mkfs", "shred", "wipefs", "fdisk", "parted", "sgdisk",
    "shutdown", "reboot", "poweroff", "halt", "init", "telinit",
    "mkfs.ext4", "mkfs.ext3", "mkfs.xfs", "mkfs.btrfs", "mkfs.vfat",
    "fsck", "mke2fs", "format",
}


class Reject(ValueError):
    pass


class NeedsAggressiveConfirmation(Reject):
    pass


@app.before_request
def protect_local_api():
    g.csp_nonce = secrets.token_urlsafe(16)
    host = request.host.lower()
    if host not in {f"127.0.0.1:{PORT}", f"localhost:{PORT}"}:
        abort(403)
    origin = request.headers.get("Origin")
    referer = request.headers.get("Referer")
    allowed = {f"http://127.0.0.1:{PORT}", f"http://localhost:{PORT}"}
    if origin and origin.rstrip("/") not in allowed:
        abort(403)
    if referer:
        try:
            p = urlsplit(referer)
            if f"{p.scheme}://{p.netloc}" not in allowed:
                abort(403)
        except ValueError:
            abort(403)
    if request.method == "POST":
        if request.headers.get("X-Token") != TOKEN:
            abort(403)
        if not request.is_json:
            abort(415)


@app.after_request
def security_headers(resp):
    nonce = getattr(g, "csp_nonce", "")
    resp.headers["Content-Security-Policy"] = f"default-src 'self'; script-src 'nonce-{nonce}'; style-src 'self' 'nonce-{nonce}'; connect-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "same-origin"
    return resp


@app.errorhandler(403)
def forbidden(_): return jsonify(error="requête locale/token/origin refusé"), 403


def in_scope_ip(ip):
    addr = ipaddress.ip_address(ip)
    for item in SCOPE.get("ips", []) + SCOPE.get("cidrs", []):
        try:
            net = ipaddress.ip_network(item, strict=False) if "/" in item else ipaddress.ip_address(item)
            if addr in net if isinstance(net, (ipaddress.IPv4Network, ipaddress.IPv6Network)) else addr == net:
                return True
        except ValueError:
            continue
    return False


def resolve_and_check(host):
    host = host.rstrip(".").lower()
    if not host: raise Reject("hôte absent")
    if "/" in host:
        try: net=ipaddress.ip_network(host,strict=True)
        except ValueError: raise Reject(f"CIDR invalide: {host}")
        if str(net)!=host or not _scope_network(net): raise Reject(f"CIDR hors scope/non canonique: {host}")
        if net.version==6 and net.overlaps(ipaddress.ip_network("::ffff:0:0/96")): raise Reject("CIDR IPv4-mapped IPv6 interdite")
        return [str(net)]
    host, kind = _canonical_host(host)
    try:
        ip = ipaddress.ip_address(host)
        ips = [str(ip)]
    except ValueError:
        allowed_domains = [str(d).lower().lstrip(".") for d in SCOPE.get("domains", [])]
        if not any(host == d or host.endswith("." + d) for d in allowed_domains):
            raise Reject(f"domaine hors scope: {host}")
        try:
            ips = sorted({x[4][0] for x in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)})
        except socket.gaierror as e:
            raise Reject(f"résolution DNS échouée: {host}: {e}")
    if not ips: raise Reject(f"aucune IP pour {host}")
    for resolved in ips:
        try:
            address=ipaddress.ip_address(resolved)
            if address.version==6 and address.ipv4_mapped: raise Reject(f"DNS a renvoyé une IPv4-mapped IPv6: {resolved}")
        except ValueError: raise Reject(f"réponse DNS invalide: {resolved}")
    bad = [ip for ip in ips if not in_scope_ip(ip)]
    if bad: raise Reject(f"IP résolue hors scope ({host}): {', '.join(bad)}")
    return ips


URL_RE = re.compile(r"https?://[^\s\"']+", re.I)
HOST_RE = re.compile(r"(?<![\w.-])(?:\d{1,3}(?:\.\d{1,3}){3}|(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,})(?::\d{1,5})?", re.I)


def _scope_network(network):
    declared=[]
    for item in SCOPE.get("cidrs", []) + SCOPE.get("ips", []):
        try: declared.append(ipaddress.ip_network(item, strict=False))
        except ValueError: continue
    return any(network.version == allowed.version and network.subnet_of(allowed) for allowed in declared)


def _canonical_host(host):
    host=host.strip().strip("[]")
    if not host or "%" in host: raise Reject(f"hôte invalide ou zone IPv6 interdite: {host}")
    if ":" in host:
        try: packed=socket.inet_pton(socket.AF_INET6,host)
        except OSError: packed=None
        if packed is not None:
            addr=ipaddress.IPv6Address(packed)
            if addr.ipv4_mapped: raise Reject("IPv4-mapped IPv6 interdite")
            if str(addr)!=host.lower(): raise Reject(f"IPv6 non canonique: {host}")
            return str(addr),"ip"
    try:
        addr=ipaddress.ip_address(host)
        if str(addr) != host.lower(): raise Reject(f"IP non canonique: {host}")
        return str(addr), "ip"
    except ValueError:
        try:
            socket.inet_aton(host)
            raise Reject(f"forme IPv4 non canonique: {host}")
        except OSError:
            pass
    if re.fullmatch(r"(?:0x[0-9a-f]+|[0-9]+)", host, re.I): raise Reject(f"forme IP non canonique: {host}")
    if not re.fullmatch(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}",host,re.I):
        raise Reject(f"hôte mal formé: {host}")
    return host.rstrip(".").lower(), "domain"


def _host_from_value(value):
    value=value.strip().strip("\"'")
    # URLs (userinfo, port, chemin et IPv6 entre crochets compris).
    if re.match(r"^https?://",value,re.I):
        try:
            parsed=urlsplit(value); host=parsed.hostname
            if parsed.port is not None and not 1 <= parsed.port <= 65535: raise Reject("port hors limites")
        except ValueError as e: raise Reject(f"URL mal formée: {e}")
        if not host: raise Reject("URL sans hôte")
        return _canonical_host(host)[0]
    if value.startswith("["):
        match=re.match(r"^\[([^]]+)\](?::\d+)?(?:/.*)?$",value)
        if not match: raise Reject(f"hôte IPv6 mal formé: {value}")
        port=re.search(r"\]:(\d+)",value)
        if port and not 1<=int(port.group(1))<=65535: raise Reject("port hors limites")
        return _canonical_host(match.group(1))[0]
    # CIDR is scope checked as a complete network, not by sampling addresses.
    if "/" in value and not value.startswith("/"):
        try:
            net=ipaddress.ip_network(value,strict=True)
            if str(net)!=value: raise Reject(f"CIDR non canonique: {value}")
            if net.version==6 and net.overlaps(ipaddress.ip_network("::ffff:0:0/96")): raise Reject("CIDR IPv4-mapped IPv6 interdite")
            if not _scope_network(net): raise Reject(f"CIDR hors scope: {value}")
            return str(net)
        except ValueError as e:
            if isinstance(e,Reject): raise
    # Raw IPv6, user@host, host:port, host/path and Host: value forms.
    if " " in value and ":" in value:
        value=value.rsplit(None,1)[-1]
    value=value.rsplit("@",1)[-1]
    if value.startswith("http://") or value.startswith("https://"):
        return _host_from_value(value)
    if "/" in value:
        value=value.split("/",1)[0]
    if value.count(":") == 1 and not value.startswith("["):
        host,port=value.rsplit(":",1)
        if port.isdigit():
            if not 1<=int(port)<=65535: raise Reject("port hors limites")
            value=host
    elif ":" in value:
        return _canonical_host(value)[0]
    return _canonical_host(value)[0]


def extract_and_check_targets(args, tool=None):
    hosts={}
    ip_pattern=re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?(?![\w.])")
    cidr_pattern=re.compile(r"(?<![\w.])(?:[0-9a-f:]+)/(?:\d{1,3})(?![\w.])",re.I)
    consumed=set()
    value_flags=set(TOOLS.get(tool,{}).get("value_flags",[])) if tool else set()
    for i,arg in enumerate(args[:-1]):
        if arg in value_flags or arg in {"-u","--url","-host","-h","-d","--target","-w"}: consumed.add(i+1)
    for index,arg in enumerate(args):
        if not arg or arg.startswith("-"): raw=arg.partition("=")[2] if "=" in arg else ""
        else: raw=arg
        candidates=[m.group(0).rstrip(".,;") for m in URL_RE.finditer(arg)]
        if not arg.startswith("/"):
            candidates += [m.group(0).rstrip(".,;") for m in HOST_RE.finditer(arg)
                           if not re.search(r"\.(txt|json|yaml|yml|lst|list|php|html|xml|zip|conf|db)$",m.group(0),re.I)]
        # Inspect naked host-like values in any argument, including headers and
        # host/path forms; never treat filesystem paths or known wordlists as targets.
        if raw and not raw.startswith("/"):
            first_component=raw.split("/",1)[0]
            if not candidates and ("/" not in raw or raw.startswith("[") or "." in first_component or ":" in first_component) and not re.search(r"\.(txt|json|yaml|yml|lst|list|php|html|xml|zip|conf|db)$",raw,re.I):
                if "." in raw or ":" in raw or "@" in raw or raw.lower().startswith("0x") or (raw.isdigit() and index not in consumed): candidates.append(raw)
        candidates += [m.group(0) for m in ip_pattern.finditer(arg)]
        candidates += [m.group(0) for m in cidr_pattern.finditer(arg)]
        candidates += [m.group(0) for m in re.finditer(r"\[([0-9a-f:]+(?:%[^]]+)?)\](?::\d+)?",arg,re.I)]
        for candidate in candidates:
            host=_host_from_value(candidate)
            if host not in hosts: hosts[host]=resolve_and_check(host)
    return hosts


def validate_command(command, confirm_aggressive=False):
    if not isinstance(command, str) or not command.strip(): raise Reject("commande vide")
    if "\0" in command or "\n" in command or "\r" in command: raise Reject("saut de ligne/octet nul interdit")
    # Les opérateurs de shell ne sont jamais acceptés comme séparateurs. Les
    # arguments cités restent des données; subprocess est toujours appelé shell=False.
    try:
        lexer = shlex.shlex(command, posix=True, punctuation_chars=";&|<>")
        lexer.whitespace_split = True; lexer.commenters = ""
        lexical = list(lexer)
    except ValueError as e:
        raise Reject(f"syntaxe invalide: {e}")
    if any(token and all(char in ";&|<>" for char in token) for token in lexical) or "`" in command or "$(" in command:
        raise Reject("opérateur ou substitution shell interdit")
    try: argv = shlex.split(command, posix=True)
    except ValueError as e: raise Reject(f"syntaxe invalide: {e}")
    if not argv: raise Reject("commande vide")
    tool = os.path.basename(argv[0])
# Mode permissif : les binaires hors catalogue sont utilisables, mais les outils
# catalogués gardent leurs validations/limites. Le scope échoue toujours fermé.
    if CONFIG.get("unrestricted") and tool not in TOOLS:
        if tool in DESTRUCTIVE:
            raise Reject(f"commande système destructrice interdite : {tool}")
        # Alias (ex. httpx -> outil Go de recon) prioritaire sur le PATH.
        exe = ALIASES.get(tool) or shutil.which(argv[0]) or (TOOLS.get(tool) or {}).get("path") or argv[0]
        if not (os.path.isabs(exe) and os.path.isfile(exe)):
            raise Reject(f"binaire introuvable sur la machine : {tool}")
        if os.path.basename(os.path.realpath(exe)) in DESTRUCTIVE:
            raise Reject(f"commande système destructrice interdite : {tool}")
        args = argv[1:]
        # Toute cible reconnue doit être autorisée. Une erreur de scope ne peut
        # jamais être convertie en absence de cible.
        ips = extract_and_check_targets(args, tool)
        return [exe] + args, tool, ips
    spec = TOOLS.get(tool)
    if not spec: raise Reject(f"outil hors whitelist: {tool}")
    exe = spec.get("path")
    if not exe or not os.path.isabs(exe): raise Reject(f"chemin binaire non configuré: {tool}")
    args = argv[1:]
    if tool == "wpscan":
        limits=CONFIG.get("limits",{}).get("wpscan",{})
        if "--throttle" not in args: args += ["--throttle",str(limits.get("throttle_seconds",{}).get("default",2))]
        if limits.get("random_user_agent_default",True) and "--random-user-agent" not in args: args.append("--random-user-agent")
    defaults={
        "ffuf":[("-rate",CONFIG["limits"]["ffuf"]["rate"]["default"]),("-t",CONFIG["limits"]["ffuf"]["threads"]["default"])],
        "nuclei":[("-rl",CONFIG["limits"]["nuclei"]["rate"]["default"]),("-c",CONFIG["limits"]["nuclei"]["concurrency"]["default"])],
        "gobuster":[("-t",CONFIG["limits"]["gobuster"]["threads"]["default"])],
        "sqlmap":[("--level",CONFIG["limits"]["sqlmap"]["level"]["default"]),("--risk",CONFIG["limits"]["sqlmap"]["risk"]["default"])],
        "nmap":[("-T",CONFIG["limits"]["nmap"]["timing"]["default"])],
    }
    for flag,default in defaults.get(tool,[]):
        if not any(arg==flag or arg.startswith(flag) for arg in args): args.extend([flag,str(default)])
    if tool=="sqlmap" and "--batch" not in args: args.append("--batch")
    allowed = set(spec.get("flags", [])); denied = set(spec.get("denied_flags", []))
    takes_value = set(spec.get("value_flags", []))
    value_positions=set()
    i = 0
    while i < len(args):
        arg = args[i]
        if any(c in arg for c in "\0\n\r"): raise Reject("argument contenant un contrôle interdit")
        if arg in denied or any(arg.startswith(f + "=") for f in denied): raise Reject(f"flag interdit: {arg}")
        if arg.startswith("-"):
            flag = arg.split("=", 1)[0]
            if flag not in allowed and arg not in allowed: raise Reject(f"flag non autorisé pour {tool}: {flag}")
            if flag in takes_value and "=" not in arg:
                i += 1
                if i >= len(args) or args[i].startswith("-"): raise Reject(f"valeur manquante: {flag}")
                value_positions.add(i)
        else:
            pattern = spec.get("argument_regex", r"^[A-Za-z0-9_./:@%+=,-]+$")
            if i in value_positions:
                owner=args[i-1]
                if owner in ("-H","--header"):
                    if not re.fullmatch(r"[A-Za-z0-9-]+:[ A-Za-z0-9._:/?=,%+@-]*",arg): raise Reject("valeur d'en-tête HTTP invalide")
                elif tool=="curl" and owner=="-w":
                    if not re.fullmatch(r"[%{}A-Za-z0-9_ .,:/\\-]+",arg): raise Reject("format curl -w invalide")
                elif not re.fullmatch(pattern,arg): raise Reject(f"argument non autorisé pour {tool}: {arg}")
            elif not re.fullmatch(pattern, arg): raise Reject(f"argument non autorisé pour {tool}: {arg}")
        i += 1
    if tool=="curl":
        for flag in ("-o","-D"):
            for j,arg in enumerate(args):
                if arg==flag and j+1<len(args): output_arg=args[j+1]
                elif arg.startswith(flag+"="): output_arg=arg.split("=",1)[1]
                else: continue
                if output_arg not in ("-","/dev/null"): raise Reject(f"chemin de sortie utilisateur interdit: {flag}")
    # Bornes de charge intégrées. Les flags de dépassement restent refusés même si
    # un modèle essaie de les ajouter; une personnalisation doit se faire en config.
    def value(flag):
        for n, a in enumerate(args):
            if a == flag and n + 1 < len(args): return args[n + 1]
            if a.startswith(flag + "="): return a.split("=", 1)[1]
        return None
    limits=CONFIG.get("limits",{})
    def check_limit(tool_key, limit_key, observed, invert=False):
        nonlocal aggressive
        spec_limit=limits.get(tool_key,{}).get(limit_key,{})
        threshold=int(spec_limit.get("max_without_confirm",observed))
        maximum=int(spec_limit.get("max_confirmed",threshold))
        bad=(observed < int(spec_limit.get("min_without_confirm",observed))) if invert else observed > threshold
        absolute_bad=(observed < int(spec_limit.get("min_confirmed",0))) if invert else observed > maximum
        if absolute_bad: raise Reject(f"limite absolue {tool_key}.{limit_key} dépassée")
        if bad:
            if not confirm_aggressive: aggressive.append(f"{tool_key}.{limit_key}={observed} dépasse {threshold}")
    aggressive=[]
    try:
        if tool=="ffuf":
            check_limit("ffuf","rate",int(value("-rate") or limits["ffuf"]["rate"]["default"]))
            check_limit("ffuf","threads",int(value("-t") or limits["ffuf"]["threads"]["default"]))
        if tool=="nuclei":
            check_limit("nuclei","rate",int(value("-rl") or limits["nuclei"]["rate"]["default"]))
            check_limit("nuclei","concurrency",int(value("-c") or limits["nuclei"]["concurrency"]["default"]))
        if tool=="gobuster": check_limit("gobuster","threads",int(value("-t") or limits["gobuster"]["threads"]["default"]))
        if tool=="nmap":
            timing=next((int(a[2:]) for a in args if re.fullmatch(r"-T[0-5]",a)),int(limits["nmap"]["timing"]["default"]))
            check_limit("nmap","timing",timing)
        if tool=="wpscan": check_limit("wpscan","throttle_seconds",int(value("--throttle") or limits["wpscan"]["throttle_seconds"]["default"]),invert=True)
        if tool=="sqlmap":
            if "--batch" not in args: raise Reject("sqlmap exige --batch")
            check_limit("sqlmap","level",int(value("--level") or limits["sqlmap"]["level"]["default"]))
            check_limit("sqlmap","risk",int(value("--risk") or limits["sqlmap"]["risk"]["default"]))
    except Reject:
        raise
    except ValueError:
        raise Reject("valeur de limite invalide")
    if aggressive: raise NeedsAggressiveConfirmation("Confirmation requise: "+", ".join(aggressive))
    # Les cibles explicites et tout host/IP inclus dans les arguments sont vérifiés.
    ips=extract_and_check_targets(args,tool)
    if spec.get("requires_target") and not ips: raise Reject("aucune cible vérifiable dans les arguments")
    return [exe] + args, tool, ips


def pin_validated_targets(argv, tool, targets):
    """Pin tools with safe, verified support; return other tools unchanged."""
    result = list(argv)
    if tool in {"curl", "ffuf", "gobuster", "sqlmap"}:
        if tool != "curl" and any(result[i] in {"-H", "--header"} for i in range(1, len(result) - 1)):
            return result
        pins = []
        headers = []
        for index, arg in enumerate(result[1:], 1):
            if not arg.lower().startswith(("http://", "https://")):
                continue
            parsed = urlsplit(arg)
            # HTTP Host pinning preserves virtual hosting; HTTPS needs SNI and
            # certificate handling, so retain DNS revalidation as its fallback.
            if tool != "curl" and parsed.scheme.lower() != "http":
                continue
            host = (parsed.hostname or "").lower().rstrip(".")
            if host not in targets or _is_ip(host):
                continue
            port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
            ips = targets[host]
            if tool == "curl":
                addresses = ",".join(f"[{ip}]" if ":" in ip else ip for ip in ips)
                pins.extend(["--resolve", f"{host}:{port}:{addresses}"])
            elif tool == "sqlmap":
                if "--host" in result or any(a.startswith("--host=") for a in result):
                    continue
                netloc = f"[{ips[0]}]" if ":" in ips[0] else ips[0]
                if parsed.port: netloc += f":{parsed.port}"
                result[index] = parsed._replace(netloc=netloc).geturl()
                pins.extend(["--host", host])
            else:
                netloc = f"[{ips[0]}]" if ":" in ips[0] else ips[0]
                if parsed.port: netloc += f":{parsed.port}"
                result[index] = parsed._replace(netloc=netloc).geturl()
                headers.extend(["-H", f"Host: {host}"])
        result.extend(pins)
        result.extend(headers)
        if tool == "sqlmap" and pins and "--ignore-redirects" not in result:
            result.append("--ignore-redirects")
    elif tool == "nmap":
        # nmap accepts literal IP targets. Avoid rewriting option values.
        value_flags = set(TOOLS[tool].get("value_flags", []))
        skip_value = False
        index = 1
        while index < len(result):
            arg = result[index]
            if skip_value:
                skip_value = False
                index += 1
                continue
            if arg in value_flags:
                skip_value = True
                index += 1
                continue
            host = arg.rstrip(".").lower()
            if not arg.startswith("-") and host in targets and not _is_ip(host):
                result[index:index + 1] = targets[host]
                index += len(targets[host])
            else:
                index += 1
    return result


def audit(command, target, ips, decision, reason="", code=None, aggressive_confirmed=False):
    row = {"timestamp": datetime.now(timezone.utc).isoformat(), "command": redact_command(command),
           "target": target, "resolved_ips": ips, "decision": decision, "reason": reason, "return_code": code,
           "aggressive_confirmed": bool(aggressive_confirmed)}
    with open(AUDIT_PATH, "a", encoding="utf-8") as f: f.write(json.dumps(row, ensure_ascii=False) + "\n")


def result_output_path(command, tool):
    safe_tool=re.sub(r"[^a-zA-Z0-9_.-]","_",tool)[:40]
    digest=hashlib.sha256(str(command).encode("utf-8","replace")).hexdigest()[:12]
    path=(Path(RESULTS_DIR)/f"{datetime.now().strftime('%Y%m%d_%H%M%S_%f')}_{safe_tool}_{digest}.txt").resolve()
    if not path.is_relative_to(Path(RESULTS_DIR).resolve()): raise Reject("chemin de sortie hors résultats")
    return path


def redact_command(command):
    try: args=shlex.split(command)
    except ValueError: return "[commande non analysable — masquée]"
    sensitive_values={"-h","--header","--cookie","-b","--data","--data-raw","--data-binary","--data-urlencode","-p","--password","--token"}
    out=[]; hide_next=False
    for arg in args:
        if hide_next: out.append("***"); hide_next=False; continue
        low=arg.lower()
        if low in sensitive_values: out.append(arg); hide_next=True; continue
        if "=" in arg and arg.split("=",1)[0].lower() in sensitive_values:
            out.append(arg.split("=",1)[0]+"=***"); continue
        if any(low.startswith(flag) and low!=flag for flag in ("-h","-b","-d","-p")):
            out.append(arg[:2]+"***"); continue
        arg=re.sub(r"(?i)(https?://)[^/@\s]+@",r"\1***@",arg)
        arg=re.sub(r"(?i)([?&](?:token|access_token|api[_-]?key|password|passwd|secret|session|cookie|auth)=)[^&#\s]+",r"\1***",arg)
        out.append(arg)
    return shlex.join(out)


def run_command(command, confirm_aggressive=False):
    ips = {}; effective_command=command
    try:
        argv, tool, ips = validate_command(command,confirm_aggressive=confirm_aggressive)
        effective_command=shlex.join([os.path.basename(argv[0]),*argv[1:]])
        spec = TOOLS.get(tool) or {"timeout": int(CONFIG.get("unrestricted_timeout", 300))}
    except NeedsAggressiveConfirmation as e:
        audit(command,"",ips,"confirmation requise",str(e))
        return {"needs_confirmation":True,"reason":str(e)}
    except Reject as e:
        audit(command, "", ips, "refusée", str(e)); return {"blocked": True, "reason": str(e)}
    target = ",".join(ips) or "local"
    try:
        # Répéter la résolution immédiatement avant lancement et refuser les jeux
        # d'adresses différents pour réduire la fenêtre de rebinding DNS.
        for host, original in ips.items():
            if set(resolve_and_check(host)) != set(original):
                raise Reject(f"réponse DNS modifiée avant exécution: {host}")
        argv = pin_validated_targets(argv, tool, ips)
        effective_command=shlex.join([os.path.basename(argv[0]),*argv[1:]])
        p = subprocess.run(argv, shell=False, capture_output=True, text=True,
                           timeout=int(spec.get("timeout", 30)), cwd=RESULTS_DIR, check=False)
        out = (p.stdout or "") + (p.stderr or "")
        truncated = len(out) > MAX_OUTPUT
        if truncated: out = out[:MAX_OUTPUT] + "\n...[sortie tronquée]"
        with result_output_path(command,tool).open("w",encoding="utf-8") as f: f.write(out)
        audit(effective_command, target, ips, "autorisée", "", p.returncode,aggressive_confirmed=confirm_aggressive)
        return {"ok": True, "code": p.returncode, "output": out, "truncated": truncated}
    except subprocess.TimeoutExpired:
        audit(effective_command, target, ips, "autorisée", "timeout", 124,aggressive_confirmed=confirm_aggressive); return {"ok": True, "code": 124, "output": "(timeout)"}
    except Reject as e:
        audit(effective_command, target, ips, "refusée", str(e)); return {"blocked": True, "reason": str(e)}
    except Exception as e:
        audit(effective_command, target, ips, "erreur", "échec interne d'exécution", 1,aggressive_confirmed=confirm_aggressive); return {"ok": False, "code": 1, "output": "(erreur interne d'exécution)"}


def parse_target(url):
    if not isinstance(url, str) or len(url) > 2048: raise Reject("cible invalide")
    if "://" not in url: url = "http://" + url
    try:
        u = urlsplit(url)
        if u.scheme not in ("http", "https") or not u.hostname or u.username or u.password: raise Reject("URL cible invalide")
        port = u.port or (443 if u.scheme == "https" else 80)
    except ValueError as e:
        raise Reject(f"URL cible invalide: {e}")
    return {"scheme": u.scheme, "host": u.hostname.lower(), "port": str(port), "type": "ip" if _is_ip(u.hostname) else "domain", "base_url": f"{u.scheme}://{u.hostname}" + (f":{u.port}" if u.port else "")}


def _is_ip(host):
    try: ipaddress.ip_address(host); return True
    except ValueError: return False


def det_plan(data):
    t=data["target"]; base=t["base_url"]; host=t["host"]
    commands=[("nmap",f"nmap -sV --top-ports 200 {host}"),("whatweb",f"whatweb --color=never {base}"),("curl",f"curl -sS -D - -o /dev/null --max-time 15 {base}"),("ffuf",f"ffuf -u {base}/FUZZ -w /usr/share/seclists/Discovery/Web-Content/common.txt -mc 200,301,302,403 -rate 20"),("curl",f"curl -sS --max-time 15 {base}/robots.txt"),("nuclei",f"nuclei -u {base} -rl 5 -c 5")]
    return {"mode":"recon","info_to_collect":[{"item":"ports ouverts","why":"services"},{"item":"technologies","why":"pistes de tests"}],"commands":[{"phase":"recon","tool":tool,"cmd":cmd,"description":tool,"priority":i+1} for i,(tool,cmd) in enumerate(commands)],"vulnerabilities":[],"notes":"Plan local déterministe — vérifie le scope avant chaque exécution."}


@app.route("/")
def index():
    with open(os.path.join(HERE,"static","index.html"),encoding="utf-8") as f: page=f.read()
    page = page.replace("__WEBCYVEX_TOKEN__", TOKEN)
    page = page.replace("<style>", f'<style nonce="{g.csp_nonce}">', 1)
    page = page.replace('<script>', f'<script nonce="{g.csp_nonce}">', 1)
    return page


@app.post("/api/plan")
def plan():
    d=request.get_json(); t=parse_target((d.get("url") or "").strip())
    try:
        resolve_and_check(t["host"])
    except Reject as e:
        return jsonify(error=str(e), hint="Déclare la cible dans scope.yaml (domains/ips/cidrs) avant de scanner."), 400
    findings=str(d.get("findings", ""))[:12000]
    data={"target":t,"findings":findings}
    started=time.time(); result=det_plan(data)
    return jsonify(source="deterministic",target=t,plan=result,elapsed=round(time.time()-started,1),model="")


@app.post("/api/exec")
def execute():
    d=request.get_json(); result=run_command(d.get("cmd", ""),confirm_aggressive=(d.get("confirm_aggressive") is True))
    if result.get("needs_confirmation"): return jsonify(result),409
    return jsonify(result)


@app.post("/api/crypto")
def crypto_operation():
    """Local MD5 and AES CTF helpers; payload stays local (no remote server, no target)."""
    d = request.get_json(silent=True) or {}
    action = str(d.get("action", ""))
    value = str(d.get("input", ""))
    if len(value) > 900_000:
        return jsonify(error="Entrée trop volumineuse (limite 900 ko)."), 413
    if action == "md5":
        return jsonify(ok=True, result=hashlib.md5(value.encode("utf-8"), usedforsecurity=False).hexdigest())
    if action not in {"ecb-encrypt", "ecb-decrypt", "cbc-encrypt", "cbc-decrypt"}:
        return jsonify(error="Opération crypto inconnue."), 400
    try:
        from Crypto.Cipher import AES
    except ImportError:
        return jsonify(error="PyCryptodome absent. Relance launch.sh après installation des dépendances."), 503
    try:
        key = bytes.fromhex(str(d.get("key_hex", "")))
        mode = AES.MODE_ECB if action.startswith("ecb-") else AES.MODE_CBC
        if mode == AES.MODE_CBC:
            iv = bytes.fromhex(str(d.get("iv_hex", "")))
            if len(iv) != AES.block_size: raise ValueError("L'IV AES-CBC doit faire 16 octets (32 caractères hex).")
        cipher = AES.new(key, mode, iv=iv) if mode == AES.MODE_CBC else AES.new(key, mode)
        if action.endswith("-encrypt"):
            raw = value.encode("utf-8")
            pad = AES.block_size - (len(raw) % AES.block_size)
            raw += bytes([pad]) * pad
            encrypted = cipher.encrypt(raw)
            return jsonify(ok=True, result=encrypted.hex())
        encrypted = bytes.fromhex(value)
        if not encrypted or len(encrypted) % AES.block_size:
            raise ValueError("Le ciphertext AES doit contenir des blocs complets de 16 octets.")
        raw = cipher.decrypt(encrypted)
        # Les challenges CTF n'utilisent pas tous PKCS#7; retire le padding seulement s'il est valide.
        pad = raw[-1]
        if 1 <= pad <= AES.block_size and raw[-pad:] == bytes([pad]) * pad:
            raw = raw[:-pad]
        return jsonify(ok=True, result=raw.decode("utf-8", "replace"), hex=raw.hex())
    except (ValueError, TypeError) as e:
        return jsonify(error=str(e) or "Paramètres AES invalides."), 400
    except Exception:
        return jsonify(error="Erreur AES; vérifie le format, la clé, l'IV et le ciphertext."), 400


def http_get(url, timeout=8, cap=300000):
    u = urlsplit(url)
    host = u.hostname; port = u.port or (443 if u.scheme == "https" else 80)
    infos = _checked_connection_info(host, port)
    infos.sort(key=lambda x: 0 if x[0] == socket.AF_INET else 1)
    last = None
    for family, stype, proto, _, sa in infos:
        sock = None
        try:
            sock = socket.socket(family, stype, proto); sock.settimeout(timeout); sock.connect(sa)
            Conn = http.client.HTTPSConnection if u.scheme == "https" else http.client.HTTPConnection
            conn = Conn(host, port, timeout=timeout)
            conn.sock = ssl.create_default_context().wrap_socket(sock, server_hostname=host) if u.scheme == "https" else sock
            path = (u.path or "/") + (("?" + u.query) if u.query else "")
            conn.request("GET", path, headers={"Host": host, "User-Agent": "webcyvex/1.0", "Connection": "close"})
            resp = conn.getresponse(); data = resp.read(cap); conn.close()
            return data.decode("utf-8", "replace")
        except Exception as e:
            last = e
            try:
                if sock: sock.close()
            except Exception: pass
            continue
    raise last or OSError("aucune connexion possible")


def _checked_connection_info(host, port):
    """Resolve twice, compare with scope, then return only the checked IP sockets."""
    allowed = set(resolve_and_check(host))
    infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
    actual = set()
    for info in infos:
        try: actual.add(str(ipaddress.ip_address(info[4][0])))
        except ValueError: raise Reject(f"adresse DNS invalide pour {host}")
    if not actual:
        raise Reject(f"aucune adresse réseau pour {host}")
    outside = actual - allowed
    if outside:
        raise Reject(f"DNS modifié ou hors scope pour {host}: {', '.join(sorted(outside))}")
    return [info for info in infos if str(ipaddress.ip_address(info[4][0])) in allowed]

@app.post("/api/jsanalyze")
def jsanalyze():
    d = request.get_json(); url = (d.get("url") or "").strip()
    if "://" not in url: url = "http://" + url
    t = parse_target(url)
    try:
        resolve_and_check(t["host"])
    except Reject as e:
        return jsonify(error=str(e), hint="Déclare la cible dans scope.yaml avant de l'analyser."), 400
    try:
        page = http_get(url)
    except Exception as e:
        return jsonify(error=f"récupération de la page: {e}"), 502
    srcs = re.findall(r'<script[^>]*\bsrc\s*=\s*["\']([^"\']+)["\']', page, re.I)[:12]
    inline = [s.strip()[:8000] for s in re.findall(r'<script(?![^>]*\bsrc\s*=)[^>]*>([\s\S]*?)</script>', page, re.I) if s.strip()]
    comments = [c.strip()[:500] for c in re.findall(r'<!--([\s\S]*?)-->', page) if c.strip()][:20]
    scripts = []
    for s in srcs:
        full = urljoin(url, s); host = (urlsplit(full).hostname or "")
        try:
            resolve_and_check(host)
        except Reject:
            scripts.append({"url": full, "content": "(hôte hors scope — non récupéré)"}); continue
        try:
            scripts.append({"url": full, "content": http_get(full)[:8000]})
        except Exception as e:
            scripts.append({"url": full, "content": f"(erreur: {e})"})
    return jsonify(scripts=scripts, inline=inline, comments=comments)

@app.post("/api/scope/add")
def scope_add():
    d = request.get_json(); url = (d.get("url") or "").strip()
    try:
        t = parse_target(url)
    except Reject as e:
        return jsonify(error=str(e)), 400
    host = t["host"]
    try:
        ips = sorted({x[4][0] for x in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)})
    except socket.gaierror as e:
        return jsonify(error=f"résolution DNS échouée: {host}: {e}"), 400
    # garde-fou : jamais l'IP de métadonnées cloud (SSRF critique)
    for ip in ips:
        if ip in ("169.254.169.254", "fd00:ec2::254"):
            return jsonify(error=f"IP interdite (métadonnées cloud): {ip}"), 400
    for key in ("domains", "ips", "cidrs"): SCOPE.setdefault(key, [])
    if host not in SCOPE["domains"]: SCOPE["domains"].append(host)
    for ip in ips:
        if ip not in SCOPE["ips"]: SCOPE["ips"].append(ip)
    with open(os.path.join(HERE, "scope.yaml"), "w", encoding="utf-8") as f:
        yaml.safe_dump({k: SCOPE[k] for k in ("domains", "ips", "cidrs")}, f, default_flow_style=True, allow_unicode=True)
    return jsonify(ok=True, host=host, ips=ips)

@app.get("/api/scope")
def scope_get():
    return jsonify({k: SCOPE.get(k, []) for k in ("domains", "ips", "cidrs")})

# =====================================================================
# Analyse déterministe d'une requête HTTP brute (style Burp) + mode diff.
# Aucun appel réseau : on parse le texte collé par l'opérateur. L'IA n'intervient
# qu'en couche fine, clairement étiquetée "hypothèse", jamais pour décider.
# =====================================================================

_JWT_RE = re.compile(r'^[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]*$')
_B64_RE = re.compile(r'^[A-Za-z0-9+/_-]{8,}={0,2}$')

# Table de référence : famille de vuln -> (libellé, OWASP Top 10, test WSTG).
_WSTG = {
    "idor":     ("Broken Access Control (IDOR)", "A01", "WSTG-ATHZ-04"),
    "bac":      ("Broken Access Control (privilège)", "A01", "WSTG-ATHZ-02"),
    "xss":      ("Cross-Site Scripting", "A03", "WSTG-INPV-01/02"),
    "sqli":     ("Injection SQL", "A03", "WSTG-INPV-05"),
    "lfi":      ("Path Traversal / LFI", "A01/A03", "WSTG-ATHZ-01"),
    "ssrf":     ("Server-Side Request Forgery", "A10", "WSTG-INPV-19"),
    "ssti":     ("Template Injection", "A03", "WSTG-INPV-18"),
    "redirect": ("Open Redirect", "A01", "WSTG-CLNT-04"),
    "cmd":      ("Command Injection", "A03", "WSTG-INPV-12"),
    "upload":   ("Upload non restreint", "A04", "WSTG-BUSL-09"),
    "session":  ("Session / Authentification", "A07", "WSTG-SESS-01"),
    "crypto":   ("Jeton/cookie forgeable", "A02", "WSTG-SESS-02"),
}


def _b64try(s):
    """Décode du base64 (std ou url-safe) si le résultat est du texte plausible."""
    s = (s or "").strip()
    if not _B64_RE.match(s):
        return None
    for variant in (s, s.replace("-", "+").replace("_", "/")):
        pad = variant + "=" * (-len(variant) % 4)
        try:
            raw = base64.b64decode(pad, validate=False)
            txt = raw.decode("utf-8")
        except Exception:
            continue
        if txt and txt.isprintable() and (txt.lstrip()[:1] in "{[" or ":" in txt or "," in txt or len(s) >= 16):
            return txt
    return None


def decode_value(v):
    """Renvoie la liste des décodages d'une valeur : url-decode, base64->json, JWT."""
    out = []
    if not isinstance(v, str) or not v.strip():
        return out
    cur = v.strip()
    ud = unquote(cur)
    if ud != cur:
        out.append({"type": "url-decode", "value": ud[:600]})
        cur = ud
    if _JWT_RE.match(cur):
        p = cur.split(".")
        hdr, pl = _b64try(p[0]), _b64try(p[1])
        alg = None
        try:
            alg = json.loads(hdr).get("alg")
        except Exception:
            pass
        out.append({"type": "jwt", "value": f"header: {hdr}\npayload: {pl}", "alg": alg})
        return out
    dec = _b64try(cur)
    if dec and dec != cur:
        is_json = dec.lstrip()[:1] in "{["
        out.append({"type": "base64 → json" if is_json else "base64", "value": dec[:600], "json": is_json})
    return out


def _sig(where, strength, key, clue, test, observe):
    label, owasp, wstg = _WSTG[key]
    return {"where": where, "strength": strength, "family": label,
            "owasp": "OWASP " + owasp, "wstg": wstg, "clue": clue, "test": test, "observe": observe}


# motifs de noms -> piste (indice FAIBLE : basé sur le nom seul)
_NAME_RULES = [
    (re.compile(r'(?:^|_)(id|uid|uuid|user_?id|account|order|doc|num|no|pid|record)$|^id$', re.I), "idor",
     "nom de paramètre d'identifiant", "incrémente/décrémente la valeur (id=2 → id=3)",
     "une autre fiche que la tienne s'affiche = IDOR"),
    (re.compile(r'(role|admin|is_?admin|priv|level|group|access|perm|manager|superuser)', re.I), "bac",
     "nom lié au rôle/privilège côté client", "mets la valeur à 'admin'/'manager'/'1' et rejoue",
     "accès à une vue/fonction réservée = contrôle d'accès cassé"),
    (re.compile(r'(url|uri|next|redirect|return|dest|callback|target|site|host|path|img|image|load|fetch|feed|proxy|webhook)', re.I), "ssrf",
     "nom qui transporte une URL/chemin", "remplace par http://127.0.0.1/ ou une URL interne",
     "le serveur requête ta valeur = SSRF (ou redirection si navigateur)"),
    (re.compile(r'(file|path|page|template|tpl|doc|include|read|download|view|lang|dir)', re.I), "lfi",
     "nom qui pointe un fichier/chemin", "essaie ../../../../etc/passwd ou php://filter",
     "contenu d'un fichier hors dossier = LFI/traversal"),
    (re.compile(r'(q|s|search|query|keyword|name|titre|title|message|comment|msg|content|email|nom)', re.I), "xss",
     "champ de texte réaffichable", "injecte <i>x</i> puis <img src=x onerror=alert(1)>",
     "le HTML est interprété dans la réponse = XSS"),
]

# motifs de VALEUR -> indice FORT (la valeur elle-même trahit la techno/piste)
_VALUE_RULES = [
    (re.compile(r'\.\./|\.\.\\|/etc/passwd|php://'), "lfi", "la valeur contient déjà un traversal",
     "confirme avec ../../../../etc/passwd", "lecture de /etc/passwd = LFI confirmée"),
    (re.compile(r'^https?://|^//|^ftp://|gopher://'), "ssrf", "la valeur est une URL complète",
     "pointe vers http://127.0.0.1/ ou http://169.254.169.254/", "réponse interne = SSRF"),
    (re.compile(r"[';\"]|\bUNION\b|\bSELECT\b|--\s|\bOR\b\s+1=1", re.I), "sqli", "la valeur ressemble à du SQL",
     "ajoute un ' et compare, puis ' OR '1'='1' -- -", "erreur SQL/comportement changé = SQLi"),
    (re.compile(r'\{\{.*\}\}|\$\{.*\}|<%.*%>'), "ssti", "syntaxe de template dans la valeur",
     "teste {{7*7}} → 49", "évaluation côté serveur = SSTI"),
    (re.compile(r'[;&|`]|\$\(' ), "cmd", "métacaractères shell dans la valeur",
     "teste ; id  ou  `id`", "sortie de commande = injection de commande"),
]


def analyze_parsed(parsed, resp_text=""):
    """Produit les points d'entrée (avec décodages) et les signaux déterministes."""
    entrypoints, signals, reflections = [], [], []
    resp_low = (resp_text or "")[:400000]

    groups = [("query", parsed["query"]), ("cookie", parsed["cookies"]),
              ("body", parsed["body"]), ("header", parsed["headers"])]
    for kind, items in groups:
        for it in items:
            name, val = it.get("name", ""), it.get("value", "")
            if kind == "header" and name.lower() in ("host", "user-agent", "accept", "accept-encoding",
                                                     "accept-language", "connection", "content-length",
                                                     "content-type", "cache-control", "sec-fetch-dest",
                                                     "sec-fetch-mode", "sec-fetch-site", "upgrade-insecure-requests"):
                continue  # headers de routine : pas des points d'entrée intéressants
            dec = decode_value(val)
            where = f"{kind} · {name}" if name else kind
            entrypoints.append({"kind": kind, "name": name, "value": val[:300], "decoded": dec})

            # --- signaux sur les décodages (ex : cookie Base64 non signé = Tricatel) ---
            for d in dec:
                if d["type"] == "jwt":
                    alg = (d.get("alg") or "").lower()
                    if alg == "none":
                        signals.append(_sig(where, "fort", "crypto", "JWT avec alg:none",
                                            "retire la signature, garde alg:none", "accepté = usurpation d'identité"))
                    else:
                        signals.append(_sig(where, "moyen", "crypto", f"JWT (alg {alg or '?'}) — modifiable si secret faible",
                                            "modifie le payload (admin:true) ; crack HS256 : hashcat -m 16500",
                                            "jeton accepté = forge de session"))
                elif d.get("json"):
                    low = d["value"].lower()
                    if any(k in low for k in ("role", "admin", "is_admin", "priv", "level", "manager", "user", "id")):
                        signals.append(_sig(where, "fort", "bac",
                                            "cookie/valeur en Base64→JSON NON signé portant un état (role/id/admin)",
                                            "change le champ (role:\"manager\"/admin:true), ré-encode en Base64, rejoue",
                                            "nouvel accès = Broken Access Control (cas Tricatel)"))

            # --- signaux sur la valeur brute (indice fort) ---
            for rx, key, clue, test, obs in _VALUE_RULES:
                if val and rx.search(val):
                    signals.append(_sig(where, "fort", key, clue, test, obs)); break

            # --- signaux sur le nom (indice faible) ---
            for rx, key, clue, test, obs in _NAME_RULES:
                if name and rx.search(name):
                    strength = "moyen" if (val or "").isdigit() and key == "idor" else "faible"
                    signals.append(_sig(where, strength, key, clue, test, obs)); break

            # --- reflet dans la réponse (indice fort pour XSS) ---
            if resp_text and val and len(val) >= 4 and not val.isdigit() and val in resp_low:
                reflections.append({"where": where, "value": val[:120]})
                signals.append(_sig(where, "fort", "xss", "valeur reflétée telle quelle dans la réponse",
                                    "injecte <i>x</i> puis <img src=x onerror=alert(1)>",
                                    "balise interprétée = XSS reflété"))

    # --- signaux globaux (méthode / content-type / réponse) ---
    if "multipart/form-data" in parsed.get("ctype", "") and "filename=" in parsed.get("raw_body", ""):
        signals.append(_sig("body · upload", "moyen", "upload", "upload de fichier détecté",
                            "tente shell.php.jpg, Content-Type falsifié, magic bytes",
                            "fichier exécutable servi = RCE"))
    if resp_text:
        rl = resp_text.lower()
        for marker in ("sql syntax", "mysql_fetch", "ora-0", "unclosed quotation", "psql:", "sqlite3"):
            if marker in rl:
                signals.append(_sig("réponse", "fort", "sqli", f"erreur SQL dans la réponse ('{marker}')",
                                    "exploite via UNION SELECT / sqlmap", "extraction de données = SQLi")); break

    # headers de bypass d'accès (toujours utiles à tester)
    signals.append(_sig("header (à ajouter)", "faible", "bac",
                        "bypass par header possible", "ajoute X-Forwarded-For: 127.0.0.1 / X-Original-URL: /admin",
                        "accès à une ressource filtrée = contournement"))
    return entrypoints, signals, reflections


def parse_http(raw):
    """Parse une requête HTTP brute (style Burp) en structure exploitable."""
    raw = (raw or "").replace("\r\n", "\n").strip("\n")
    if not raw.strip():
        return None
    head, _, body = raw.partition("\n\n")
    lines = head.split("\n")
    first = lines[0].split()
    method = first[0] if first else ""
    target = first[1] if len(first) > 1 else ""
    version = first[2] if len(first) > 2 else ""
    headers, cookies, host, ctype = [], [], "", ""
    for ln in lines[1:]:
        if ":" not in ln:
            continue
        k, _, v = ln.partition(":")
        k, v = k.strip(), v.strip()
        headers.append({"name": k, "value": v})
        kl = k.lower()
        if kl == "host": host = v
        if kl == "content-type": ctype = v.lower()
        if kl == "cookie":
            for c in v.split(";"):
                if "=" in c:
                    cn, _, cv = c.strip().partition("=")
                    cookies.append({"name": cn.strip(), "value": cv.strip()})
    path, _, query = target.partition("?")
    qparams = []
    if query:
        for pair in query.split("&"):
            pn, _, pv = pair.partition("=")
            qparams.append({"name": pn, "value": unquote(pv)})
    bparams, bkind = [], "none"
    b = body.strip()
    if b:
        if "application/json" in ctype or b[:1] in "{[":
            bkind = "json"
            try:
                j = json.loads(b)
                def walk(o, pre=""):
                    if isinstance(o, dict):
                        for k, v in o.items(): walk(v, f"{pre}{k}.")
                    elif isinstance(o, list):
                        for i, v in enumerate(o): walk(v, f"{pre}{i}.")
                    else:
                        bparams.append({"name": pre.rstrip("."), "value": str(o)})
                walk(j)
            except Exception:
                bkind = "json (invalide)"
        elif "x-www-form-urlencoded" in ctype or ("=" in b and "\n" not in b):
            bkind = "form"
            for pair in b.split("&"):
                pn, _, pv = pair.partition("=")
                bparams.append({"name": pn, "value": unquote(pv)})
        else:
            bkind = "raw"
    return {"method": method, "path": path, "version": version, "host": host, "ctype": ctype,
            "headers": headers, "cookies": cookies, "query": qparams,
            "body_kind": bkind, "body": bparams, "raw_body": b[:2000]}


def _ep_map(parsed):
    m = {}
    for kind, items in (("query", parsed["query"]), ("cookie", parsed["cookies"]), ("body", parsed["body"])):
        for it in items:
            m[f"{kind}·{it.get('name','')}"] = it.get("value", "")
    return m


def diff_requests(a, b, ra="", rb=""):
    """Compare deux requêtes (A/B) : c'est là qu'on PROUVE un BAC/IDOR (2 rôles)."""
    ma, mb = _ep_map(a), _ep_map(b)
    changed, onlyA, onlyB = [], [], []
    for k in sorted(set(ma) | set(mb)):
        if k in ma and k in mb:
            if ma[k] != mb[k]:
                changed.append({"where": k, "a": ma[k][:120], "b": mb[k][:120]})
        elif k in ma:
            onlyA.append(k)
        else:
            onlyB.append(k)
    resp = None
    if ra or rb:
        la, lb = ra.split("\n"), rb.split("\n")
        setA = set(x.strip() for x in la)
        added = [x.strip()[:160] for x in lb if x.strip() and x.strip() not in setA][:25]
        resp = {"len_a": len(ra), "len_b": len(rb), "added_in_b": added}
    return {"changed": changed, "only_a": onlyA, "only_b": onlyB, "response": resp}


def http_send(method, scheme, host, port, path, headers, body=b"", timeout=12, cap=400000, verify_tls=True):
    """Envoie une requête HTTP arbitraire (Repeater). IPv4 d'abord, aucune redirection."""
    infos = _checked_connection_info(host, port)
    infos.sort(key=lambda x: 0 if x[0] == socket.AF_INET else 1)
    last = None
    for family, stype, proto, _, sa in infos:
        sock = None
        try:
            sock = socket.socket(family, stype, proto); sock.settimeout(timeout); sock.connect(sa)
            Conn = http.client.HTTPSConnection if scheme == "https" else http.client.HTTPConnection
            conn = Conn(host, port, timeout=timeout)
            if scheme == "https":
                context = ssl.create_default_context() if verify_tls else ssl._create_unverified_context()
                conn.sock = context.wrap_socket(sock, server_hostname=host)
            else:
                conn.sock = sock
            h = dict(headers)
            if body: h["Content-Length"] = str(len(body))
            h.setdefault("Connection", "close")
            conn.request(method, path, body=body or None, headers=h)
            resp = conn.getresponse()
            data = resp.read(cap)
            rh = [f"{k}: {v}" for k, v in resp.getheaders()]
            conn.close()
            return resp.status, resp.reason, rh, data.decode("utf-8", "replace")
        except Exception as e:
            last = e
            try:
                if sock: sock.close()
            except Exception: pass
            continue
    raise last or OSError("connexion impossible")


@app.post("/api/replay")
def replay():
    """Repeater : rejoue une requête HTTP brute. Scope vérifié fail-closed (PAS d'auto-ajout
    de l'hôte : l'hôte doit déjà être dans scope.yaml), TLS vérifié par défaut, aucune redirection."""
    d = request.get_json() or {}
    raw = (d.get("req") or "").replace("\r\n", "\n").strip("\n")
    if not raw.strip():
        return jsonify(error="Requête vide."), 400
    head, _, body = raw.partition("\n\n")
    lines = head.split("\n")
    first = lines[0].split()
    if len(first) < 2:
        return jsonify(error="1re ligne invalide (ex : GET /chemin HTTP/1.1)."), 400
    method, target = first[0].upper(), first[1]
    if not re.fullmatch(r"[A-Z][A-Z0-9!#$%&'*+.^_`|~-]{0,31}", method):
        return jsonify(error="Méthode HTTP invalide."), 400
    headers, host = {}, ""
    for ln in lines[1:]:
        if ":" not in ln: continue
        k, _, v = ln.partition(":"); k, v = k.strip(), v.strip()
        if k.lower() == "content-length": continue  # recalculé
        headers[k] = v
        if k.lower() == "host": host = v
    if "://" in target:
        u = urlsplit(target)
        if host and u.hostname:
            try: host_authority = urlsplit("//" + host)
            except ValueError: return jsonify(error="Header Host invalide."), 400
            if (host_authority.hostname or "").lower() != u.hostname.lower():
                return jsonify(error="Host et autorité de l'URL absolue ne correspondent pas."), 400
        target = (u.path or "/") + (("?" + u.query) if u.query else "")
        host = host or u.netloc
    if not host:
        return jsonify(error="Header Host manquant."), 400
    try:
        authority = urlsplit("//" + host)
        hoststr = authority.hostname or ""
        port = authority.port
    except ValueError:
        return jsonify(error="Header Host invalide."), 400
    if not hoststr:
        return jsonify(error="Header Host invalide."), 400
    scheme = "https" if (d.get("https") is True or port == 443) else "http"
    port = port or (443 if scheme == "https" else 80)
    try:
        resolve_and_check(hoststr)
    except Reject as e:
        return jsonify(error=str(e)), 400
    except socket.gaierror as e:
        return jsonify(error=f"résolution DNS échouée: {hoststr}: {e}"), 400
    if not target.startswith("/"): target = "/" + target
    try:
        status, reason, rh, rbody = http_send(method, scheme, hoststr, port, target, headers,
                                              body.encode("utf-8", "replace"),
                                              verify_tls=not (d.get("insecure_tls") is True))
    except Exception as e:
        return jsonify(error=f"envoi: {e}"), 502
    full = f"HTTP {status} {reason}\n" + "\n".join(rh) + "\n\n" + rbody
    return jsonify(ok=True, status=status, reason=reason, url=f"{scheme}://{host}{target}", response=full[:400000])


@app.post("/api/reqanalyze")
def reqanalyze():
    d = request.get_json() or {}
    parsed = parse_http(d.get("req", ""))
    if not parsed:
        return jsonify(error="Colle une requête HTTP brute (1re ligne : MÉTHODE /chemin HTTP/1.1)."), 400
    resp = str(d.get("resp", ""))[:400000]
    entrypoints, signals, reflections = analyze_parsed(parsed, resp)
    order = {"fort": 0, "moyen": 1, "faible": 2}
    signals.sort(key=lambda s: order.get(s["strength"], 3))

    out = {"request": {k: parsed[k] for k in ("method", "path", "host", "ctype", "body_kind")},
           "entrypoints": entrypoints, "signals": signals, "reflections": reflections, "diff": None, "ai": None}

    # mode diff (2e requête/réponse)
    parsedB = parse_http(d.get("reqB", ""))
    if parsedB:
        out["diff"] = diff_requests(parsed, parsedB, resp, str(d.get("respB", ""))[:400000])

    return jsonify(out)


# --- Rapport Markdown d'une analyse ---
def _md_report(parsed, resp, parsedB, respB):
    eps, sigs, refl = analyze_parsed(parsed, resp)
    order = {"fort": 0, "moyen": 1, "faible": 2}
    sigs.sort(key=lambda s: order.get(s["strength"], 3))
    L = [f"# Rapport d'analyse — {parsed['method']} {parsed['path']}",
         f"_Généré par WebCyvex le {datetime.now().strftime('%Y-%m-%d %H:%M')}_  ",
         f"Hôte : `{parsed['host']}` · Content-Type : `{parsed['ctype'] or '—'}` · Body : `{parsed['body_kind']}`",
         "", "## Points d'entrée"]
    for e in eps:
        L.append(f"- **{e['kind']} · {e['name'] or '(sans nom)'}** = `{e['value']}`")
        for dd in e["decoded"]:
            L.append(f"  - décodé ({dd['type']}) : `{dd['value']}`" + (f"  (alg={dd['alg']})" if dd.get("alg") else ""))
    L += ["", "## Indices déterministes (triés par force)"]
    for s in sigs:
        L += [f"### [{s['strength'].upper()}] {s['family']} — {s['owasp']} · {s['wstg']}",
              f"- **où** : `{s['where']}`", f"- **indice** : {s['clue']}",
              f"- **test** : `{s['test']}`", f"- **observer** : {s['observe']}"]
    if refl:
        L += ["", "## Reflets (XSS probable)"] + [f"- `{r['where']}` → `{r['value']}` reflété" for r in refl]
    if parsedB:
        dif = diff_requests(parsed, parsedB, resp, respB)
        L += ["", "## Diff A vs B"] + [f"- `{c['where']}` : A=`{c['a']}` → B=`{c['b']}`" for c in dif["changed"]]
        if dif["response"] and dif["response"]["added_in_b"]:
            L += ["", "**Lignes apparues dans la réponse B :**"] + [f"  - `{l}`" for l in dif["response"]["added_in_b"]]
    L += ["", "---", "_WebCyvex · cibles autorisées uniquement (CTF/labs/scope)._"]
    return "\n".join(L)


@app.post("/api/report")
def report():
    d = request.get_json() or {}
    parsed = parse_http(d.get("req", ""))
    if not parsed: return jsonify(error="Aucune requête à rapporter."), 400
    parsedB = parse_http(d.get("reqB", ""))
    md = _md_report(parsed, str(d.get("resp", ""))[:400000], parsedB, str(d.get("respB", ""))[:400000])
    repdir = os.path.join(RESULTS_DIR, "reports"); os.makedirs(repdir, exist_ok=True)
    name = f"analyse_{datetime.now().strftime('%Y%m%d_%H%M%S')}.md"
    path = os.path.join(repdir, name)
    with open(path, "w", encoding="utf-8") as f: f.write(md)
    return jsonify(ok=True, path=path, name=name, markdown=md)


# --- Proxy d'interception (moteur mitmproxy) : capture le trafic du navigateur ---
PROXY_PORT = int(os.environ.get("WEBCYVEX_PROXY_PORT", "8080"))
PROXY_FLOWS = os.path.join(RESULTS_DIR, "proxy_flows.jsonl")
PROXY_ADDON = os.path.join(RESULTS_DIR, "_mitm_addon.py")
MITM_CA = os.path.expanduser("~/.mitmproxy/mitmproxy-ca-cert.pem")
_PROXY = {"proc": None}

_ADDON_SRC = r'''
import json, time, os
from mitmproxy import http
PATH = __FLOWS_PATH__
MAX_FLOWS = 2000
flow_count = 0
def _req(flow):
    r = flow.request
    lines = [r.method + " " + r.path + " HTTP/1.1"]
    for k, v in r.headers.items(): lines.append(k + ": " + v)
    try: body = r.get_text(strict=False) or ""
    except Exception: body = ""
    return "\n".join(lines) + "\n\n" + body[:20000]
def _resp(flow):
    r = flow.response
    if not r: return ""
    lines = ["HTTP " + str(r.status_code) + " " + (r.reason or "")]
    for k, v in r.headers.items(): lines.append(k + ": " + v)
    try: body = r.get_text(strict=False) or ""
    except Exception: body = ""
    return "\n".join(lines) + "\n\n" + body[:40000]
def response(flow: http.HTTPFlow):
    global flow_count
    try:
        if flow_count >= MAX_FLOWS: return
        rq, rs = flow.request, flow.response
        rec = {"t": time.time(), "method": rq.method, "scheme": rq.scheme, "host": rq.host,
               "port": rq.port, "path": rq.path, "status": rs.status_code if rs else None,
               "len": len(rs.content) if rs and rs.content else 0,
               "ctype": rs.headers.get("content-type", "") if rs else "",
               "req": _req(flow), "resp": _resp(flow)}
        with open(PATH, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
        os.chmod(PATH, 0o600)
        flow_count += 1
    except Exception:
        pass
'''


def _proxy_running():
    p = _PROXY.get("proc")
    return bool(p and p.poll() is None)


@app.post("/api/proxy/start")
def proxy_start():
    if not _proxy_running():
        try:
            probe = socket.socket()
            try: probe.bind(("127.0.0.1", PROXY_PORT))
            finally: probe.close()
            with open(PROXY_ADDON, "w", encoding="utf-8") as f:
                f.write(_ADDON_SRC.replace("__FLOWS_PATH__", json.dumps(PROXY_FLOWS)))
            fd = os.open(PROXY_FLOWS, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            os.close(fd); os.chmod(PROXY_FLOWS, 0o600)
            _PROXY["proc"] = subprocess.Popen(
                ["mitmdump", "-q", "-s", PROXY_ADDON, "--listen-host", "127.0.0.1",
                 "--listen-port", str(PROXY_PORT), "--set", "flow_detail=0"],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
        except FileNotFoundError:
            return jsonify(error="mitmproxy non installé (sudo apt install -y mitmproxy)"), 500
        except OSError as e:
            return jsonify(error=f"port proxy {PROXY_PORT} occupé ou inaccessible: {e}"), 409
        except Exception as e:
            return jsonify(error=f"démarrage proxy: {e}"), 500
        time.sleep(1.2)
        if not _proxy_running():
            _PROXY["proc"] = None
            return jsonify(error="mitmdump n'a pas démarré; vérifie son installation et le port proxy."), 500
    return jsonify(ok=True, running=_proxy_running(), port=PROXY_PORT, ca=MITM_CA,
                   ca_exists=os.path.exists(MITM_CA))


@app.post("/api/proxy/stop")
def proxy_stop():
    p = _PROXY.get("proc")
    if p and p.poll() is None:
        try: os.killpg(os.getpgid(p.pid), signal.SIGTERM)
        except Exception:
            try: p.terminate()
            except Exception: pass
    _PROXY["proc"] = None
    return jsonify(ok=True, running=False)


@app.get("/api/proxy/status")
def proxy_status():
    n = 0
    try:
        with open(PROXY_FLOWS, encoding="utf-8") as f: n = sum(1 for _ in f)
    except Exception: pass
    return jsonify(running=_proxy_running(), port=PROXY_PORT, flows_count=n,
                   ca=MITM_CA, ca_exists=os.path.exists(MITM_CA))


def _read_flows():
    out = []
    try:
        with open(PROXY_FLOWS, encoding="utf-8") as f:
            for line in f:
                try: out.append(json.loads(line))
                except Exception: pass
    except Exception: pass
    return out


@app.get("/api/proxy/flows")
def proxy_flows():
    flows = _read_flows()
    light = [{"i": i, "method": r.get("method"), "scheme": r.get("scheme"), "host": r.get("host"),
              "path": (r.get("path") or "")[:120], "status": r.get("status"),
              "len": r.get("len"), "ctype": (r.get("ctype") or "").split(";")[0]}
             for i, r in enumerate(flows)]
    return jsonify(flows=light, total=len(flows))


@app.get("/api/proxy/flow")
def proxy_flow():
    flows = _read_flows()
    try: i = int(request.args.get("i", "-1"))
    except ValueError: i = -1
    if 0 <= i < len(flows):
        r = flows[i]
        return jsonify(req=r.get("req", ""), resp=r.get("resp", ""), host=r.get("host"), scheme=r.get("scheme"))
    return jsonify(error="flux introuvable"), 404


@app.post("/api/proxy/clear")
def proxy_clear():
    try: open(PROXY_FLOWS, "w").close()
    except Exception: pass
    return jsonify(ok=True)


if __name__ == "__main__":
    print(f"[+] WebCyvex sur http://{HOST}:{PORT}")
    app.run(host=HOST, port=PORT, threaded=True, use_reloader=False)
