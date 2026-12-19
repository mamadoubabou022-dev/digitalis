#!/usr/bin/env python3
"""Collecteur local DIGITALIS — lecture seule, commandes fixes, jamais de shell.

Usage :
  python collector/collector.py status --json
  python collector/collector.py collect --source system --limit 200 --output events.json
  python collector/collector.py collect --source system --limit 200 --send https://digitalis.exemple --token <jeton de paire>
  python collector/collector.py export --input events.json --format json --output out.json

Garde-fous : commandes en liste blanche, shell=False, timeout, nombre d'événements borné, aucune élévation
automatique (pas de sudo/runas), masquage des secrets AVANT toute écriture/envoi, consentement avant envoi.
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import subprocess
import sys
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from app.security.redaction import redact  # noqa: E402

VERSION = "1.0.0"
MAX_LIMIT = 1000
DEFAULT_LIMIT = 200
MAX_OUTPUT_BYTES = 4 * 1024 * 1024
TIMEOUT_S = 60
ALLOWED_LINUX_FILES = {"syslog": "/var/log/syslog", "auth": "/var/log/auth.log", "kern": "/var/log/kern.log"}
WINDOWS_LOGS = {"system": "System", "application": "Application"}  # « Security » exige l'élévation : exclu par défaut


def detect_os() -> str:
    s = platform.system().lower()
    return "windows" if s == "windows" else "linux" if s == "linux" else "unsupported"


def clamp_limit(value) -> int:
    try:
        n = int(value)
    except (TypeError, ValueError):
        raise SystemExit("--limit doit être un entier.")
    return max(1, min(n, MAX_LIMIT))


# --------------------------------------------------------------------------- construction des commandes
def build_command(os_family: str, source: str, limit: int) -> list[str]:
    """Retourne la liste d'arguments d'une commande de la liste blanche. Aucune valeur libre n'y entre
    hormis `limit` (entier borné) et le nom de journal pris dans une table fixe."""
    limit = clamp_limit(limit)
    if os_family == "linux":
        if source == "system":
            return ["journalctl", "-p", "warning..alert", "-n", str(limit), "-o", "json", "--no-pager"]
        if source in ALLOWED_LINUX_FILES:
            return ["tail", "-n", str(limit), ALLOWED_LINUX_FILES[source]]
    if os_family == "windows" and source in ("system", "application"):
        log = WINDOWS_LOGS[source]
        ps = (f"Get-WinEvent -LogName {log} -MaxEvents {limit} | "
              "Select-Object Id,ProviderName,LevelDisplayName,TimeCreated,MachineName,Message | ConvertTo-Json -Depth 3")
        return ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps]
    raise SystemExit(f"Source '{source}' non autorisée sur {os_family}.")


def run_readonly(cmd: list[str]) -> tuple[str, str | None]:
    """Exécute une commande de la liste blanche. Retourne (sortie, erreur affichable)."""
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=TIMEOUT_S, shell=False, check=False)  # noqa: S603
    except FileNotFoundError:
        return "", f"Commande introuvable : {cmd[0]}"
    except subprocess.TimeoutExpired:
        return "", "Délai dépassé lors de la collecte."
    if p.returncode != 0:
        msg = (p.stderr or "").strip()[:300]
        if "permission" in msg.lower() or "denied" in msg.lower() or "accès" in msg.lower():
            return "", f"Permission refusée ({msg}). Relancez avec un compte autorisé : DIGITALIS ne demande pas d'élévation."
        return "", f"Échec de la collecte (code {p.returncode}) : {msg}"
    out = p.stdout
    if len(out.encode("utf-8", "ignore")) > MAX_OUTPUT_BYTES:
        out = out.encode("utf-8", "ignore")[:MAX_OUTPUT_BYTES].decode("utf-8", "ignore")
        out += "\n"  # tronqué : le serveur rejettera la dernière ligne si elle est incomplète
    return out, None


def sanitize(text: str) -> str:
    """Masque les secrets avant écriture/envoi (le serveur masque aussi : défense en profondeur)."""
    return "\n".join(redact(line) for line in text.splitlines())


# --------------------------------------------------------------------------- envoi
def _post(url: str, token: str, payload: dict) -> dict:
    if not url.startswith("https://") and not url.startswith(("http://127.0.0.1", "http://localhost")):
        raise SystemExit("Envoi refusé : URL HTTPS requise (HTTP autorisé uniquement vers localhost).")
    req = urllib.request.Request(url, data=json.dumps(payload).encode(), method="POST",
                                 headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:  # noqa: S310 (schéma contrôlé ci-dessus)
            return json.loads(r.read())
    except urllib.error.HTTPError as e:
        try:
            detail = json.loads(e.read()).get("error", {}).get("message", "")
        except Exception:  # noqa: BLE001
            detail = ""
        raise SystemExit(f"Le serveur a refusé l'envoi (HTTP {e.code}) : {detail}")
    except urllib.error.URLError as e:
        raise SystemExit(f"Serveur injoignable : {e.reason}")


# --------------------------------------------------------------------------- commandes
def cmd_status(args) -> int:
    osf = detect_os()
    sources = {}
    if osf == "linux":
        sources["system"] = "journalctl"
        for k, path in ALLOWED_LINUX_FILES.items():
            sources[k] = "lisible" if os.access(path, os.R_OK) else "non lisible (permissions) ou absent"
    elif osf == "windows":
        sources = {k: "Get-WinEvent" for k in WINDOWS_LOGS}
    info = {"collector_version": VERSION, "os_family": osf, "hostname": platform.node(), "sources": sources,
            "elevation": "non demandée", "mode": "lecture seule"}
    print(json.dumps(info, ensure_ascii=False, indent=2) if args.json else
          "\n".join(f"{k}: {v}" for k, v in info.items()))
    return 0 if osf != "unsupported" else 1


def cmd_collect(args) -> int:
    osf = detect_os()
    if osf == "unsupported":
        print("Système non supporté (Windows ou Linux uniquement).", file=sys.stderr)
        return 1
    limit = clamp_limit(args.limit)
    cmd = build_command(osf, args.source, limit)
    print(f"Collecte en lecture seule : {' '.join(cmd[:4])}… (max {limit} événements)", file=sys.stderr)
    out, err = run_readonly(cmd)
    if err:
        print(err, file=sys.stderr)
        return 2
    text = sanitize(out)
    n = len([ln for ln in text.splitlines() if ln.strip()])
    print(f"{n} ligne(s) collectée(s), secrets masqués.", file=sys.stderr)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(text)
        print(f"Écrit dans {args.output}", file=sys.stderr)
    if args.send:
        if not args.token:
            print("--token requis pour --send.", file=sys.stderr)
            return 1
        if not args.yes:
            if input(f"Envoyer {n} ligne(s) expurgée(s) à {args.send} ? [o/N] ").strip().lower() not in ("o", "oui", "y", "yes"):
                print("Envoi annulé.", file=sys.stderr)
                return 0
        base = args.send.rstrip("/")
        _post(f"{base}/api/collectors/heartbeat", args.token, {"hostname": platform.node(), "os_family": osf, "version": VERSION})
        res = _post(f"{base}/api/log-imports", args.token,
                    {"content": text, "source": "collector", "os_hint": osf, "filename": f"collector-{args.source}.log"})
        print(f"Import créé : {res['import_id']} ({res['event_count']} événements). Ouvrez DIGITALIS pour lancer l'analyse.", file=sys.stderr)
    if not args.output and not args.send:
        print(text)
    return 0


def cmd_export(args) -> int:
    with open(args.input, encoding="utf-8") as f:
        text = f.read()
    text = sanitize(text)
    with open(args.output, "w", encoding="utf-8") as f:
        f.write(text)
    print(f"Exporté ({args.format}) vers {args.output}", file=sys.stderr)
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="collector", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("status", help="OS détecté et sources disponibles")
    s.add_argument("--json", action="store_true")
    s.set_defaults(fn=cmd_status)
    c = sub.add_parser("collect", help="Collecter des journaux (lecture seule)")
    c.add_argument("--source", default="system", choices=["system", "application", "syslog", "auth", "kern"])
    c.add_argument("--limit", default=DEFAULT_LIMIT)
    c.add_argument("--output")
    c.add_argument("--send", metavar="URL", help="URL de base du serveur DIGITALIS (HTTPS)")
    c.add_argument("--token", help="jeton de paire (POST /api/collectors/pair)")
    c.add_argument("--yes", action="store_true", help="ne pas demander confirmation avant l'envoi")
    c.set_defaults(fn=cmd_collect)
    e = sub.add_parser("export", help="Réécrire un fichier de collecte après masquage")
    e.add_argument("--input", required=True)
    e.add_argument("--format", default="json", choices=["json"])
    e.add_argument("--output", required=True)
    e.set_defaults(fn=cmd_export)
    args = p.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
