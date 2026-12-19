"""Export du rapport (JSON, CSV, Markdown, PDF) — cohérent avec le rapport affiché (AC-08)."""
from __future__ import annotations

import csv
import io
import json


def to_json(report: dict) -> bytes:
    return json.dumps(report, ensure_ascii=False, indent=2).encode()


def to_csv(report: dict) -> bytes:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["diagnostic_id", "gravite", "hypothese", "regle", "confiance", "event_id", "horodatage_utc",
                "provider", "code", "niveau", "message_expurge"])
    for h in report["hypotheses"]:
        for ev in h["evidence"]:
            w.writerow([report["id"], h["severity"], _csv_safe(h["title"]), h["rule_code"] or "", h["confidence"],
                        ev["event_id"], ev["timestamp_utc"] or "", _csv_safe(ev["provider"] or ""),
                        ev["event_code"] or "", ev["severity"], _csv_safe(ev["message_redacted"])])
    return buf.getvalue().encode("utf-8-sig")


def _csv_safe(v: str) -> str:
    """Neutralise l'injection de formules (Excel) dans les cellules provenant de journaux non fiables."""
    return "'" + v if v and v[0] in "=+-@\t\r" else v


def to_markdown(report: dict) -> bytes:
    L = [f"# Rapport DIGITALIS — {report['id']}", "",
         f"- Gravité : **{report['severity']}**", f"- Système : {report['os_family']}",
         f"- Événements analysés : {report['events_analyzed']}", f"- Jeu de règles : {report['ruleset_version']}",
         f"- Date : {report['created_at']}", "", "## Résumé", report["summary"], ""]
    for i, h in enumerate(report["hypotheses"], 1):
        L += [f"## Hypothèse {i} — {h['title']}", f"Gravité : {h['severity']} · Confiance : {h['confidence']} ({h['confidence_reason']})",
              "", h["cause"], "", "**Preuves**"]
        for ev in h["evidence"]:
            L.append(f"- `{ev['event_id'][:8]}` {ev['timestamp_utc'] or 'sans date'} · {ev['provider'] or '?'} · "
                     f"{ev['event_code'] or '-'} · {ev['message_redacted'][:200]}")
        if h["checks"]:
            L += ["", "**Vérifications (non destructives)**"] + [f"- {c}" for c in h["checks"]]
        for r in h["remediations"]:
            L += ["", f"**Remédiation proposée : {r['title']}** (risque {r['risk']}, décision : {r.get('decision') or 'en attente'})",
                  f"```\n{r['command']}\n```", f"Retour arrière : {r['rollback']}"]
        L.append("")
    if report.get("ai_explanation"):
        L += ["## Explication IA (à vérifier)", report["ai_explanation"]["summary"], ""]
    L += ["## Limites"] + [f"- {x}" for x in report["limitations"]]
    return "\n".join(L).encode()


def to_pdf(report: dict) -> bytes:
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.platypus import Preformatted, SimpleDocTemplate, Paragraph, Spacer
    from xml.sax.saxutils import escape

    styles = getSampleStyleSheet()
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, title=f"Rapport DIGITALIS {report['id']}")
    P = lambda t, s="BodyText": Paragraph(escape(t), styles[s])  # noqa: E731 — tout est échappé (données non fiables)
    story = [P("Rapport de diagnostic DIGITALIS", "Title"),
             P(f"Gravité : {report['severity']} — Système : {report['os_family']} — {report['events_analyzed']} événements"),
             Spacer(1, 8), P("Résumé", "Heading2"), P(report["summary"])]
    for i, h in enumerate(report["hypotheses"], 1):
        story += [Spacer(1, 8), P(f"Hypothèse {i} — {h['title']}", "Heading3"),
                  P(f"Gravité {h['severity']} · Confiance {h['confidence']} ({h['confidence_reason']})"), P(h["cause"]),
                  P("Preuves :", "Heading4")]
        for ev in h["evidence"][:15]:
            story.append(Preformatted(f"{ev['event_id'][:8]} {ev['timestamp_utc'] or '-'} {ev['provider'] or '?'} "
                                      f"[{ev['event_code'] or '-'}]\n  {ev['message_redacted'][:160]}", styles["Code"]))
        for c in h["checks"]:
            story.append(P("• " + c))
        for r in h["remediations"]:
            story += [P(f"Remédiation : {r['title']} (risque {r['risk']}, décision : {r.get('decision') or 'en attente'})"),
                      Preformatted(r["command"], styles["Code"])]
    story += [Spacer(1, 8), P("Limites", "Heading3")] + [P("• " + x) for x in report["limitations"]]
    doc.build(story)
    return buf.getvalue()


EXPORTERS = {
    "json": (to_json, "application/json", "json"),
    "csv": (to_csv, "text/csv; charset=utf-8", "csv"),
    "md": (to_markdown, "text/markdown; charset=utf-8", "md"),
    "pdf": (to_pdf, "application/pdf", "pdf"),
}
