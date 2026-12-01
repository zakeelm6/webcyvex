#!/usr/bin/env python3
# Ajoute une cible (domaine + IPs résolues) à scope.yaml de WebCyvex.
# CIBLES AUTORISÉES UNIQUEMENT (CTF, labs, scope bug bounty).
# Usage : python3 scope-add.py http://cible:port/   [--remove]
import sys, socket, os, yaml
from urllib.parse import urlparse
if len(sys.argv) < 2:
    sys.exit("usage: python3 scope-add.py <url|host> [--remove]")
raw = sys.argv[1]; remove = "--remove" in sys.argv
host = urlparse(raw if "://" in raw else "http://" + raw).hostname
HERE = os.path.dirname(os.path.abspath(__file__)); f = os.path.join(HERE, "scope.yaml")
sc = yaml.safe_load(open(f)) or {}
for k in ("domains", "ips", "cidrs"): sc.setdefault(k, [])
try:
    ips = sorted({x[4][0] for x in socket.getaddrinfo(host, None)})
except socket.gaierror as e:
    sys.exit(f"résolution DNS échouée pour {host}: {e}")
if remove:
    sc["domains"] = [d for d in sc["domains"] if d != host]
    sc["ips"] = [i for i in sc["ips"] if i not in ips]
    action = "retiré"
else:
    if host not in sc["domains"]: sc["domains"].append(host)
    for ip in ips:
        if ip not in sc["ips"]: sc["ips"].append(ip)
    action = "ajouté"
yaml.safe_dump(sc, open(f, "w"), default_flow_style=True, allow_unicode=True)
print(f"{action} : {host}  (IPs: {', '.join(ips)})")
print("scope.yaml :", {k: sc[k] for k in ('domains','ips','cidrs')})
