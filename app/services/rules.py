"""Moteur de règles déterministes, versionnées, avec preuves (couche 1 du dossier)."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime

RULESET_VERSION = "2026.12.1"


@dataclass(frozen=True)
class Rule:
    code: str
    version: str
    title: str
    severity: str                      # critical | error | warning | info
    os: tuple[str, ...]                # ("linux",) / ("windows",) / both
    cause: str
    checks: tuple[str, ...]
    remediation_ids: tuple[str, ...] = ()
    references: tuple[str, ...] = ()
    provider: str | None = None        # regex (insensible à la casse)
    codes: tuple[str, ...] = ()        # identifiants d'événements (Windows)
    message: str | None = None         # regex sur le message expurgé
    min_count: int = 1                 # nb min de correspondances
    window_seconds: int | None = None  # fenêtre pour min_count
    _p: re.Pattern | None = field(default=None, repr=False, compare=False)
    _m: re.Pattern | None = field(default=None, repr=False, compare=False)

    def __post_init__(self):
        object.__setattr__(self, "_p", re.compile(self.provider, re.I) if self.provider else None)
        object.__setattr__(self, "_m", re.compile(self.message, re.I) if self.message else None)

    def matches(self, ev: dict) -> bool:
        if ev["os_family"] not in self.os:
            return False
        if self.codes and str(ev.get("event_code")) not in self.codes:
            return False
        if self._p and not (ev.get("provider") and self._p.search(ev["provider"])):
            return False
        if self._m and not self._m.search(ev.get("message_redacted") or ""):
            return False
        return True


MS = "https://learn.microsoft.com/en-us/windows/win32/Events/windows-events"
JD = "https://www.freedesktop.org/software/systemd/man/latest/journalctl.html"

RULES: tuple[Rule, ...] = (
    # ------------------------------ Linux
    Rule("LNX-OOM", "1.0", "Processus tué par manque de mémoire (OOM killer)", "critical", ("linux",),
         "La mémoire disponible a été épuisée ; le noyau a terminé un processus pour la libérer.",
         ("Vérifier la mémoire libre : free -h", "Identifier les gros consommateurs : ps aux --sort=-%mem | head",
          "Lire les messages noyau précédents : journalctl -k --no-pager | grep -i oom"),
         ("LNX-FREE-MEM",), (JD,), message=r"out of memory|oom-kill|killed process \d+"),
    Rule("LNX-DISK-FULL", "1.0", "Espace disque insuffisant", "error", ("linux",),
         "Une partition est pleine ; les écritures échouent (journaux, bases de données, mises à jour).",
         ("Afficher l'occupation : df -h", "Chercher les gros répertoires : du -xh / --max-depth=1 2>/dev/null | sort -h | tail"),
         ("LNX-DF",), (), message=r"no space left on device|disk quota exceeded"),
    Rule("LNX-FS-RO", "1.0", "Système de fichiers remonté en lecture seule / erreur ext4", "critical", ("linux",),
         "Le noyau a détecté une erreur de système de fichiers ou de disque et a basculé la partition en lecture seule.",
         ("Examiner les erreurs disque : journalctl -k --no-pager | grep -iE 'ext4|xfs|i/o error'",
          "Vérifier l'état SMART avec smartctl -H /dev/<disque> (si installé)"),
         ("LNX-MOUNT-STATE",), (), message=r"remounting filesystem read-only|ext4-fs error|xfs.*corruption"),
    Rule("LNX-IO-ERR", "1.0", "Erreurs d'entrée/sortie disque", "error", ("linux",),
         "Le noyau signale des erreurs I/O, symptôme possible d'un disque ou câble défaillant.",
         ("Consulter dmesg : dmesg --level=err,crit | tail -50", "Contrôler SMART : smartctl -a /dev/<disque>"),
         (), (), message=r"i/o error|blk_update_request|buffer i/o error", min_count=2, window_seconds=600),
    Rule("LNX-SVC-TIMEOUT", "1.0", "Délai dépassé au démarrage/arrêt d'un service", "error", ("linux",),
         "Un service systemd n'a pas terminé son démarrage ou son arrêt dans le délai imparti.",
         ("Statut du service : systemctl status <service>", "Journal du service : journalctl -u <service> -n 100 --no-pager",
          "Vérifier ses dépendances : systemctl list-dependencies <service>"),
         ("LNX-SVC-STATUS", "LNX-SVC-RESTART"), (JD,),
         message=r"(start|stop|stopping|activation) operation timed out|timed out|service timeout"),
    Rule("LNX-SVC-FAIL", "1.0", "Échec d'un service systemd", "error", ("linux",),
         "Une unité systemd s'est terminée en erreur ; la cause se trouve dans les messages du service lui-même.",
         ("Statut du service : systemctl status <service>", "Journal : journalctl -u <service> -n 100 --no-pager"),
         ("LNX-SVC-STATUS", "LNX-SVC-RESTART"), (JD,),
         message=r"failed with result|failed to start|main process exited, code=exited, status=[1-9]"),
    Rule("LNX-SEGV", "1.0", "Plantage d'application (segmentation fault)", "error", ("linux",),
         "Un programme a accédé à une zone mémoire invalide (bug, bibliothèque incompatible, mémoire défectueuse).",
         ("Identifier le binaire dans le message segfault", "Vérifier les mises à jour récentes du paquet concerné",
          "Tester la mémoire (memtest86+) si plusieurs programmes plantent"),
         (), (), message=r"segfault at|general protection fault|traps: .* trap"),
    Rule("LNX-DNS", "1.0", "Échec de résolution DNS", "warning", ("linux",),
         "Le système n'arrive pas à résoudre des noms de domaine : résolveur injoignable, configuration réseau ou DNS erronée.",
         ("Tester : resolvectl query example.org", "Voir la configuration : resolvectl status ou cat /etc/resolv.conf",
          "Tester la connectivité IP : ping -c 3 1.1.1.1"),
         ("LNX-DNS-STATUS",), (), message=r"temporary failure in name resolution|servfail|name or service not known|dns.*(timeout|unreachable)"),
    Rule("LNX-SSH-BRUTE", "1.0", "Nombreux échecs d'authentification SSH", "warning", ("linux",),
         "Plusieurs échecs de connexion en peu de temps : erreur de mot de passe répétée ou tentative d'intrusion automatisée.",
         ("Lister les sources : journalctl -u ssh --no-pager | grep 'Failed password' | tail",
          "Vérifier si les clés/mots de passe attendus sont corrects"),
         (), (), message=r"failed password for|authentication failure", min_count=5, window_seconds=600),
    Rule("LNX-PERM", "1.0", "Accès refusé (permissions)", "warning", ("linux",),
         "Un processus n'a pas les droits nécessaires sur un fichier, un socket ou un périphérique (permissions, SELinux/AppArmor).",
         ("Contrôler les droits : ls -l <chemin>", "Vérifier AppArmor/SELinux : aa-status ou ausearch -m avc -ts recent"),
         (), (), message=r"permission denied|operation not permitted|avc:\s+denied"),
    # ------------------------------ Windows
    Rule("WIN-1000", "1.0", "Plantage d'application (Application Error)", "error", ("windows",),
         "Une application s'est arrêtée brutalement ; le module en faute est indiqué dans le message.",
         ("Noter l'application et le module en faute", "Vérifier les mises à jour de l'application/pilotes",
          "Consulter les événements précédents dans Observateur d'événements > Application"),
         ("WIN-SFC",), (MS,), provider=r"application error", codes=("1000",)),
    Rule("WIN-1002", "1.0", "Application ne répond plus (Application Hang)", "error", ("windows",),
         "Une application a cessé de répondre : blocage d'un thread, ressources insuffisantes ou dépendance indisponible.",
         ("Vérifier le service applicatif et ses dépendances", "Consulter les événements précédents",
          "Vérifier l'utilisation CPU/mémoire au moment du blocage"),
         ("WIN-SVC-QUERY",), (MS,), provider=r"application hang", codes=("1002",)),
    Rule("WIN-SCM-FAIL", "1.0", "Échec ou arrêt inattendu d'un service Windows", "error", ("windows",),
         "Le Gestionnaire de contrôle des services signale un service qui ne démarre pas ou s'arrête de façon inattendue.",
         ("Identifier le service dans le message", "Vérifier ses dépendances : sc qc <service>",
          "Consulter les événements précédents du même service"),
         ("WIN-SVC-QUERY", "WIN-SVC-RESTART"), (MS,), provider=r"service control manager", codes=("7000", "7001", "7009", "7011", "7023", "7031", "7034")),
    Rule("WIN-41", "1.0", "Redémarrage sans arrêt propre (Kernel-Power 41)", "critical", ("windows",),
         "Le système a redémarré sans s'arrêter correctement : coupure d'alimentation, plantage système ou gel.",
         ("Chercher un BugCheck (ID 1001) ou 6008 proches", "Vérifier l'alimentation/batterie et les températures",
          "Contrôler les pilotes récemment mis à jour"),
         (), (MS,), provider=r"kernel-power", codes=("41",)),
    Rule("WIN-6008", "1.0", "Arrêt précédent inattendu", "error", ("windows",),
         "Le journal indique que l'arrêt précédent du système n'était pas prévu.",
         ("Corréler avec les événements 41 / 1001", "Vérifier l'alimentation et la stabilité système"),
         (), (MS,), provider=r"eventlog", codes=("6008",)),
    Rule("WIN-DISK", "1.0", "Erreurs de disque / système de fichiers", "critical", ("windows",),
         "Des erreurs matérielles ou de système de fichiers sont signalées sur un volume.",
         ("Sauvegarder les données importantes", "Vérifier l'état du disque : Get-PhysicalDisk | Get-StorageReliabilityCounter",
          "Planifier chkdsk (voir catalogue)"),
         ("WIN-DISK-HEALTH",), (MS,), provider=r"^disk$|ntfs|storahci|stornvme", codes=("7", "11", "51", "55", "98", "153", "129")),
    Rule("WIN-DNS", "1.0", "Échec de résolution de nom (DNS Client)", "warning", ("windows",),
         "Le client DNS n'a pas pu résoudre un nom : serveur DNS injoignable ou configuration réseau incorrecte.",
         ("Tester : Resolve-DnsName example.org", "Voir la configuration : Get-DnsClientServerAddress", "Tester la connectivité : Test-NetConnection 1.1.1.1"),
         ("WIN-DNS-CONFIG",), (MS,), provider=r"dns[- ]client", codes=("1014",)),
    Rule("WIN-4625", "1.0", "Échecs d'ouverture de session répétés", "warning", ("windows",),
         "Plusieurs échecs d'authentification : mot de passe erroné répété ou tentative d'intrusion.",
         ("Identifier compte et adresse source dans les preuves", "Vérifier le verrouillage de comptes"),
         (), (MS,), provider=r"security-auditing", codes=("4625",), min_count=5, window_seconds=600),
    # ------------------------------ Générique
    Rule("GEN-TIMEOUT", "1.0", "Délai dépassé (timeout)", "warning", ("linux", "windows"),
         "Une opération n'a pas abouti dans le temps imparti ; le composant concerné est lent ou indisponible.",
         ("Identifier le service/composant dans le message", "Vérifier sa disponibilité et ses dépendances (réseau, base de données)"),
         (), (), message=r"timed? ?out|timeout"),
    Rule("GEN-CONN-REFUSED", "1.0", "Connexion refusée", "warning", ("linux", "windows"),
         "Le service cible n'écoute pas sur le port visé ou un pare-feu bloque la connexion.",
         ("Vérifier que le service cible est démarré", "Tester le port : Test-NetConnection <hôte> -Port <port> (Windows) / nc -zv <hôte> <port> (Linux)"),
         (), (), message=r"connection refused|econnrefused|actively refused"),
)

RULES_BY_CODE = {r.code: r for r in RULES}
_SEV_ORDER = {"critical": 4, "error": 3, "warning": 2, "info": 1, "unknown": 0}


def sev_rank(s: str) -> int:
    return _SEV_ORDER.get(s, 0)


def _ts(ev: dict) -> datetime | None:
    t = ev.get("timestamp_utc")
    return datetime.fromisoformat(t) if t else None


def apply_rules(events: list[dict], rules: tuple[Rule, ...] = RULES) -> list[dict]:
    """Retourne les correspondances : [{rule, events:[...]}]. Un événement peut déclencher plusieurs règles
    génériques ; les règles spécifiques masquent les règles génériques sur le même événement."""
    hits: list[dict] = []
    claimed_by_specific: set[str] = set()
    ordered = sorted(rules, key=lambda r: (r.code.startswith("GEN-"), r.code))
    for rule in ordered:
        matched = [e for e in events if rule.matches(e)]
        if rule.code.startswith("GEN-"):
            matched = [e for e in matched if e["event_id"] not in claimed_by_specific]
        if len(matched) < rule.min_count:
            continue
        if rule.min_count > 1 and rule.window_seconds:
            matched = _densest_window(matched, rule.min_count, rule.window_seconds)
            if not matched:
                continue
        if not rule.code.startswith("GEN-"):
            claimed_by_specific.update(e["event_id"] for e in matched)
        hits.append({"rule": rule, "events": matched})
    return hits


def _densest_window(matched: list[dict], need: int, window: int) -> list[dict]:
    timed = sorted((e for e in matched if _ts(e)), key=_ts)
    if len(timed) < need:
        # sans horodatage on ne peut pas prouver la fenêtre : on n'accepte que si assez d'événements non datés
        return matched if len(matched) >= need and not timed else []
    best: list[dict] = []
    j = 0
    for i in range(len(timed)):
        while (_ts(timed[i]) - _ts(timed[j])).total_seconds() > window:
            j += 1
        if i - j + 1 > len(best):
            best = timed[j:i + 1]
    return best if len(best) >= need else []
