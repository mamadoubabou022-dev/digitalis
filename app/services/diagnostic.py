"""Corrélation + construction du diagnostic (couches 1, 2 et 4 du dossier)."""
from __future__ import annotations

from datetime import datetime

from app.services.remediation import remediations_for
from app.services.rules import RULESET_VERSION, apply_rules, sev_rank

CORRELATION_WINDOW_S = 120
MAX_CONTEXT_PER_HYPOTHESIS = 5


def _ts(ev: dict) -> datetime | None:
    t = ev.get("timestamp_utc")
    return datetime.fromisoformat(t) if t else None


def correlate(hit_events: list[dict], all_events: list[dict], window: int = CORRELATION_WINDOW_S) -> list[dict]:
    """Événements warning/error proches AVANT le premier événement de la règle, même hôte (si connu).
    C'est une corrélation temporelle explicite — elle ne prouve pas la causalité."""
    timed = [e for e in hit_events if _ts(e)]
    if not timed:
        return []
    first = min(timed, key=_ts)
    t0 = _ts(first)
    ids = {e["event_id"] for e in hit_events}
    related = []
    for e in all_events:
        if e["event_id"] in ids or e["severity"] not in ("warning", "error", "critical") or not _ts(e):
            continue
        if first.get("hostname") and e.get("hostname") and e["hostname"] != first["hostname"]:
            continue
        delta = (t0 - _ts(e)).total_seconds()
        if 0 <= delta <= window:
            related.append((delta, e))
    related.sort(key=lambda x: x[0])
    return [e for _, e in related[:MAX_CONTEXT_PER_HYPOTHESIS]]


def _confidence(rule, events: list[dict], context: list[dict], distinct_rules: int) -> tuple[str, str]:
    """Confiance QUALITATIVE (pas une probabilité calibrée) + explication des critères."""
    reasons = []
    score = 0
    if rule.codes:
        score += 1
        reasons.append("identifiant d'événement exact")
    if len(events) >= 3:
        score += 1
        reasons.append(f"{len(events)} événements concordants")
    elif len(events) == 1:
        reasons.append("un seul événement")
    if context:
        score += 1
        reasons.append(f"{len(context)} événement(s) proche(s) corrélé(s) dans le temps")
    if distinct_rules >= 2:
        score += 1
        reasons.append("plusieurs signatures concordantes")
    if all(not e.get("timestamp_utc") for e in events):
        score -= 1
        reasons.append("horodatage absent (corrélation impossible)")
    level = "high" if score >= 3 else "medium" if score >= 2 else "low"
    return level, "; ".join(reasons) or "preuve minimale"


def build_diagnostic(events: list[dict], *, os_family: str | None = None) -> dict:
    """Construit le diagnostic à partir des événements normalisés. Ne dépend pas de l'IA."""
    if not events:
        raise ValueError("Aucun événement à analyser.")
    os_family = os_family or max({e["os_family"] for e in events}, key=lambda o: sum(1 for e in events if e["os_family"] == o))
    hits = apply_rules(events)
    hits.sort(key=lambda h: (-sev_rank(h["rule"].severity), -len(h["events"])))
    hypotheses = []
    for h in hits:
        rule, evs = h["rule"], h["events"]
        context = correlate(evs, events)
        conf, why = _confidence(rule, evs, context, len(hits))
        hypotheses.append({
            "rule_code": rule.code, "rule_version": rule.version, "title": rule.title, "severity": rule.severity,
            "cause": rule.cause, "kind": "rule_match",
            "evidence_event_ids": [e["event_id"] for e in evs][:20],
            "context_event_ids": [e["event_id"] for e in context],
            "confidence": conf, "confidence_reason": why,
            "checks": list(rule.checks),
            "remediations": remediations_for(rule.remediation_ids, os_family),
            "references": list(rule.references),
        })

    if hypotheses:
        top = hypotheses[0]
        severity = top["severity"]
        summary = (f"{len(hypotheses)} signature(s) détectée(s) sur {len(events)} événement(s). "
                   f"Cause la plus probable : {top['title']}. Ces conclusions sont des hypothèses fondées sur les journaux fournis.")
        status = "rules_matched"
    else:
        problem = sorted((e for e in events if e["severity"] in ("critical", "error")),
                         key=lambda e: -sev_rank(e["severity"]))[:5]
        severity = "info" if not problem else "warning"
        summary = ("Aucune signature connue ne correspond à ces journaux. DIGITALIS n'invente pas de cause : "
                   + (f"{len(problem)} événement(s) d'erreur sont listés comme pistes à vérifier." if problem
                      else "aucune erreur évidente n'a été trouvée."))
        status = "no_match"
        if problem:
            hypotheses.append({
                "rule_code": None, "rule_version": None, "title": "Erreurs non classées (piste à vérifier)",
                "severity": "warning", "cause": "Aucune règle ne couvre ces erreurs ; une analyse manuelle est nécessaire.",
                "kind": "lead_to_verify", "evidence_event_ids": [e["event_id"] for e in problem], "context_event_ids": [],
                "confidence": "low", "confidence_reason": "aucune signature connue", "checks": [
                    "Rechercher le message exact dans la documentation officielle du composant",
                    "Consulter les événements qui précèdent immédiatement"],
                "remediations": [], "references": [],
            })
    return {
        "os_family": os_family, "severity": severity, "summary": summary, "status": status,
        "ruleset_version": RULESET_VERSION, "events_analyzed": len(events), "hypotheses": hypotheses,
        "limitations": [
            "Un journal ne suffit pas toujours à prouver une cause racine.",
            "La confiance est qualitative (non calibrée sur un corpus étiqueté).",
            "Une corrélation temporelle ne prouve pas une causalité.",
        ],
        "ai_explanation": None,
    }
