"""Parseurs : journaux bruts -> événements normalisés (modèle commun, section 16 du dossier).

Formats MVP : journalctl JSON/JSONL, export Windows XML, export Windows JSON (Get-WinEvent | ConvertTo-Json),
texte syslog Linux, texte générique « horodatage NIVEAU message ».
EVTX binaire : détecté et refusé avec un message clair (extension prévue via python-evtx).
"""
from __future__ import annotations

import json
import re
import uuid
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from typing import Any

from app.security.redaction import neutralize_control_chars, redact

PARSER_VERSION = "1.0.0"
MAX_MESSAGE_LEN = 4000
MAX_EVENTS = 20000


class ParseError(ValueError):
    """Format non supporté ou contenu invalide (message affichable à l'utilisateur)."""


# --------------------------------------------------------------------------- utilitaires
def _severity_from_syslog_priority(p: Any) -> str:
    try:
        p = int(p)
    except (TypeError, ValueError):
        return "unknown"
    if p <= 2:
        return "critical"
    if p == 3:
        return "error"
    if p == 4:
        return "warning"
    return "info"


def _severity_from_windows_level(level: Any) -> str:
    if isinstance(level, str):
        l = level.strip().lower()
        mapping = {
            "critical": "critical", "critique": "critical",
            "error": "error", "erreur": "error",
            "warning": "warning", "avertissement": "warning",
            "information": "info", "informational": "info", "info": "info",
        }
        if l in mapping:
            return mapping[l]
        if l.isdigit():
            level = int(l)
        else:
            return "unknown"
    return {1: "critical", 2: "error", 3: "warning", 4: "info", 5: "info", 0: "info"}.get(level, "unknown")


def _severity_from_text(word: str) -> str:
    w = word.lower()
    if w in ("crit", "critical", "fatal", "emerg", "alert"):
        return "critical"
    if w in ("err", "error", "severe"):
        return "error"
    if w in ("warn", "warning"):
        return "warning"
    if w in ("info", "notice", "debug"):
        return "info"
    return "unknown"


def _iso(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat()


def _parse_iso(value: str) -> datetime | None:
    v = value.strip().replace("Z", "+00:00")
    # tronque les fractions > 6 chiffres (EVTX XML : 7 chiffres)
    v = re.sub(r"(\.\d{6})\d+", r"\1", v)
    for fmt in (None, "%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M:%S,%f", "%Y/%m/%d %H:%M:%S"):
        try:
            return datetime.fromisoformat(v) if fmt is None else datetime.strptime(v, fmt)
        except ValueError:
            continue
    return None


def _make_event(*, ts, os_family, host, source_type, provider, code, severity, message, raw_ref) -> dict:
    msg = neutralize_control_chars(str(message or ""))[:MAX_MESSAGE_LEN]
    return {
        "event_id": str(uuid.uuid4()),
        "timestamp_utc": _iso(ts),
        "os_family": os_family,
        "hostname": host or None,
        "source_type": source_type,
        "provider": (str(provider) if provider else None),
        "event_code": (str(code) if code not in (None, "") else None),
        "severity": severity,
        "message_redacted": redact(msg),
        "raw_ref": raw_ref,
        "parser_version": PARSER_VERSION,
    }


# --------------------------------------------------------------------------- journalctl JSON
def parse_journalctl_json(content: str) -> list[dict]:
    entries: list[dict] = []
    stripped = content.strip()
    if stripped.startswith("["):
        try:
            data = json.loads(stripped)
        except json.JSONDecodeError as e:
            raise ParseError(f"JSON invalide : {e}") from e
        entries = [e for e in data if isinstance(e, dict)]
    else:
        for i, line in enumerate(stripped.splitlines(), 1):
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError as e:
                raise ParseError(f"Ligne {i} : JSON invalide ({e.msg})") from e
            if isinstance(obj, dict):
                entries.append(obj)
    events = []
    for idx, e in enumerate(entries, 1):
        ts = None
        raw_ts = e.get("__REALTIME_TIMESTAMP")
        if raw_ts is not None:
            try:
                ts = datetime.fromtimestamp(int(raw_ts) / 1_000_000, tz=timezone.utc)
            except (ValueError, OverflowError, OSError):
                ts = None
        msg = e.get("MESSAGE", "")
        if isinstance(msg, list):  # journalctl encode les messages binaires en tableau d'octets
            try:
                msg = bytes(msg).decode("utf-8", "replace")
            except (TypeError, ValueError):
                msg = "[message binaire]"
        provider = e.get("SYSLOG_IDENTIFIER") or e.get("_COMM") or e.get("_SYSTEMD_UNIT")
        events.append(
            _make_event(
                ts=ts, os_family="linux", host=e.get("_HOSTNAME"), source_type="journalctl",
                provider=provider, code=e.get("MESSAGE_ID") or e.get("_SYSTEMD_UNIT"),
                severity=_severity_from_syslog_priority(e.get("PRIORITY")),
                message=msg, raw_ref=f"entry:{idx}",
            )
        )
    return events


# --------------------------------------------------------------------------- Windows XML
_NS_RE = re.compile(r"\{[^}]*\}")


def _strip_ns(tag: str) -> str:
    return _NS_RE.sub("", tag)


def parse_windows_xml(content: str) -> list[dict]:
    lowered = content.lower()
    # Protection XXE / « billion laughs » : on refuse DOCTYPE et ENTITY.
    if "<!doctype" in lowered or "<!entity" in lowered:
        raise ParseError("XML refusé : DOCTYPE/ENTITY non autorisés.")
    text = content.strip()
    # Un export peut contenir plusieurs <Event> sans racine : on enveloppe.
    text = re.sub(r"^<\?xml[^>]*\?>", "", text).strip()
    if not text.startswith("<Events"):
        text = f"<Events>{text}</Events>"
    try:
        root = ET.fromstring(text)
    except ET.ParseError as e:
        raise ParseError(f"XML invalide : {e}") from e
    events = []
    nodes = [n for n in root.iter() if _strip_ns(n.tag) == "Event"]
    for idx, ev in enumerate(nodes, 1):
        system = next((c for c in ev if _strip_ns(c.tag) == "System"), None)
        if system is None:
            continue
        info: dict[str, Any] = {}
        for c in system:
            name = _strip_ns(c.tag)
            if name == "Provider":
                info["provider"] = c.get("Name")
            elif name == "TimeCreated":
                info["time"] = c.get("SystemTime")
            else:
                info[name] = (c.text or "").strip()
        data_parts = []
        for d in ev.iter():
            n = _strip_ns(d.tag)
            if n in ("Data", "Message", "string") and d.text and d.text.strip():
                key = d.get("Name")
                data_parts.append(f"{key}={d.text.strip()}" if key else d.text.strip())
        ts = _parse_iso(info["time"]) if info.get("time") else None
        events.append(
            _make_event(
                ts=ts, os_family="windows", host=info.get("Computer"), source_type="eventlog",
                provider=info.get("provider"), code=info.get("EventID"),
                severity=_severity_from_windows_level(int(info["Level"]) if str(info.get("Level", "")).isdigit() else info.get("Level")),
                message=" | ".join(data_parts) or f"Event {info.get('EventID')}", raw_ref=f"event:{idx}",
            )
        )
    return events


# --------------------------------------------------------------------------- Windows JSON
def _parse_win_json_time(v: Any) -> datetime | None:
    if isinstance(v, str):
        m = re.match(r"/Date\((-?\d+)\)/", v)
        if m:
            return datetime.fromtimestamp(int(m.group(1)) / 1000, tz=timezone.utc)
        return _parse_iso(v)
    if isinstance(v, dict) and "value" in v:
        return _parse_win_json_time(v["value"])
    return None


def parse_windows_json(content: str) -> list[dict]:
    try:
        data = json.loads(content)
    except json.JSONDecodeError:
        data = []
        for i, line in enumerate(content.strip().splitlines(), 1):
            if not line.strip():
                continue
            try:
                data.append(json.loads(line))
            except json.JSONDecodeError as e:
                raise ParseError(f"Ligne {i} : JSON invalide ({e.msg})") from e
    if isinstance(data, dict):
        data = [data]
    if not isinstance(data, list):
        raise ParseError("JSON Windows : liste d'événements attendue.")
    events = []
    for idx, e in enumerate(data, 1):
        if not isinstance(e, dict):
            continue
        events.append(
            _make_event(
                ts=_parse_win_json_time(e.get("TimeCreated")), os_family="windows",
                host=e.get("MachineName"), source_type="eventlog",
                provider=e.get("ProviderName"), code=e.get("Id"),
                severity=_severity_from_windows_level(e.get("LevelDisplayName") or e.get("Level")),
                message=e.get("Message") or "", raw_ref=f"event:{idx}",
            )
        )
    return events


# --------------------------------------------------------------------------- texte
_SYSLOG_RE = re.compile(
    r"^(?P<ts>(?:[A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2})|(?:\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?))"
    r"\s+(?P<host>\S+)\s+(?P<proc>[^\s:\[]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<msg>.*)$"
)
_GENERIC_RE = re.compile(
    r"^(?P<ts>\d{4}[-/]\d{2}[-/]\d{2}[ T]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+"
    r"\[?(?P<lvl>[A-Za-z]+)\]?\s+(?P<msg>.*)$"
)
_MONTHS = {m: i for i, m in enumerate(["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], 1)}

_ERR_WORDS = re.compile(r"(?i)\b(fatal|panic|segfault|oom|killed|failed|failure|denied|error|critical|refused|timed? ?out|unreachable)\b")
_WARN_WORDS = re.compile(r"(?i)\b(warn(?:ing)?|retry|deprecated|slow)\b")


def _guess_text_severity(msg: str) -> str:
    if _ERR_WORDS.search(msg):
        return "error"
    if _WARN_WORDS.search(msg):
        return "warning"
    return "info"


def parse_text(content: str, *, default_os: str = "linux", source_type: str = "syslog", year: int | None = None) -> list[dict]:
    year = year or datetime.now(timezone.utc).year
    events = []
    for idx, line in enumerate(content.splitlines(), 1):
        line = line.rstrip()
        if not line.strip():
            continue
        m = _SYSLOG_RE.match(line)
        if m:
            ts_raw = m.group("ts")
            if ts_raw[0].isdigit():
                ts = _parse_iso(ts_raw)
            else:
                mon, day, hms = ts_raw.split(None, 2)
                try:
                    ts = datetime.strptime(f"{year} {_MONTHS[mon]} {day} {hms}", "%Y %m %d %H:%M:%S").replace(tzinfo=timezone.utc)
                except (ValueError, KeyError):
                    ts = None
            msg = m.group("msg")
            events.append(_make_event(ts=ts, os_family="linux", host=m.group("host"), source_type=source_type,
                                      provider=m.group("proc"), code=None, severity=_guess_text_severity(msg),
                                      message=msg, raw_ref=f"line:{idx}"))
            continue
        g = _GENERIC_RE.match(line)
        if g:
            sev = _severity_from_text(g.group("lvl"))
            msg = g.group("msg")
            if sev == "unknown":
                sev = _guess_text_severity(msg)
            events.append(_make_event(ts=_parse_iso(g.group("ts").replace(",", ".")), os_family=default_os, host=None,
                                      source_type="pasted_text" if source_type == "pasted_text" else "application",
                                      provider=None, code=None, severity=sev, message=msg, raw_ref=f"line:{idx}"))
            continue
        events.append(_make_event(ts=None, os_family=default_os, host=None, source_type="pasted_text", provider=None,
                                  code=None, severity=_guess_text_severity(line), message=line, raw_ref=f"line:{idx}"))
    return events


# --------------------------------------------------------------------------- détection
def detect_format(content: str, filename: str | None = None) -> str:
    s = content.lstrip("\ufeff").lstrip()
    if s.startswith("ElfFile"):
        raise ParseError("Fichier EVTX binaire détecté : non pris en charge dans le MVP. "
                         "Exportez en XML/JSON (Get-WinEvent | ConvertTo-Json) ou utilisez le collecteur local.")
    if "\x00" in s[:2048]:
        raise ParseError("Contenu binaire non supporté (formats acceptés : texte, JSON, JSONL, XML).")
    if s.startswith("<"):
        return "windows_xml"
    if s.startswith("[") or s.startswith("{"):
        first = s.splitlines()[0] if s.splitlines() else s
        if "__REALTIME_TIMESTAMP" in s[:4000] or "SYSLOG_IDENTIFIER" in s[:4000] or "_SYSTEMD_UNIT" in s[:4000] or "PRIORITY" in first:
            return "journalctl_json"
        if "ProviderName" in s[:4000] or "TimeCreated" in s[:4000] or '"LogName"' in s[:4000]:
            return "windows_json"
        return "journalctl_json" if s.startswith("{") else "windows_json"
    return "text"


def parse_content(content: str, *, filename: str | None = None, os_hint: str | None = None, pasted: bool = False) -> tuple[str, list[dict]]:
    """Retourne (format détecté, événements). Lève ParseError pour un format invalide."""
    if not content or not content.strip():
        raise ParseError("Contenu vide.")
    fmt = detect_format(content, filename)
    if fmt == "journalctl_json":
        events = parse_journalctl_json(content)
    elif fmt == "windows_json":
        events = parse_windows_json(content)
    elif fmt == "windows_xml":
        events = parse_windows_xml(content)
    else:
        events = parse_text(content, default_os=os_hint or "linux", source_type="pasted_text" if pasted else "syslog")
    if not events:
        raise ParseError("Aucun événement exploitable trouvé dans ce contenu.")
    if len(events) > MAX_EVENTS:
        raise ParseError(f"Trop d'événements ({len(events)} > {MAX_EVENTS}). Réduisez la période.")
    if os_hint in ("windows", "linux"):
        for e in events:
            if e["os_family"] != os_hint and fmt == "text":
                e["os_family"] = os_hint
    return fmt, events
