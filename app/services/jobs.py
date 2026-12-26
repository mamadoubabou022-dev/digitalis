import json
import threading
import uuid
from datetime import datetime, timezone

from app.db import audit, get_db, new_id


def _now():
    return datetime.now(timezone.utc).isoformat()


def create_job(owner_id: str) -> str:
    job_id = str(uuid.uuid4())
    db = get_db()
    db.execute(
        "INSERT INTO jobs (id, owner_id, status, created_at, updated_at) VALUES (?, ?, ?, ?, ?)",
        (job_id, owner_id, "pending", _now(), _now()),
    )
    db.commit()
    return job_id


def update_job(job_id: str, status: str, result_id=None, error=None):
    db = get_db()
    db.execute(
        "UPDATE jobs SET status = ?, result_id = ?, error = ?, updated_at = ? WHERE id = ?",
        (status, result_id, error, _now(), job_id),
    )
    db.commit()


def get_job(job_id: str, owner_id: str):
    db = get_db()
    row = db.execute(
        "SELECT * FROM jobs WHERE id = ? AND owner_id = ?",
        (job_id, owner_id),
    ).fetchone()
    return dict(row) if row else None


def run_diagnostic_job(job_id: str, import_id: str, ai_consent: bool, app):
    """Exécute le diagnostic dans un thread séparé."""
    with app.app_context():
        try:
            update_job(job_id, "running")

            from app.api.routes import _events_of
            from app.services.diagnostic import build_diagnostic
            from app.services.ai_adapter import run_ai

            db = get_db()
            imp = db.execute("SELECT * FROM log_imports WHERE id = ?", (import_id,)).fetchone()
            if not imp:
                update_job(job_id, "failed", error="Import introuvable")
                return

            events = _events_of(import_id)
            diag = build_diagnostic(events, os_family=imp["os_family"])

            diag["ai_consent"] = ai_consent
            if ai_consent:
                explanation, note = run_ai(app.extensions.get("digitalis_ai"), diag, events)
                diag["ai_explanation"] = explanation
                diag["ai_note"] = note

            diag_id = new_id()
            diag["created_at"] = _now()
            remediations = []
            for hyp in diag["hypotheses"]:
                for rem in hyp["remediations"]:
                    rem["remediation_id"] = new_id()
                    remediations.append((rem["remediation_id"], diag_id, rem["id"], rem["risk"],
                                         json.dumps(rem, ensure_ascii=False)))

            db.execute(
                "INSERT INTO diagnostics (id, import_id, owner_id, severity, summary, report, ai_used, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    diag_id,
                    import_id,
                    imp["owner_id"],
                    diag["severity"],
                    diag["summary"],
                    json.dumps(diag),
                    1 if ai_consent else 0,
                    diag["created_at"],
                ),
            )
            db.executemany(
                "INSERT INTO remediations (id, diagnostic_id, catalog_id, risk, data) VALUES (?, ?, ?, ?, ?)",
                remediations,
            )
            audit(imp["owner_id"], "diagnostic", diag_id, {"ai_consent": ai_consent})
            db.commit()
            update_job(job_id, "done", result_id=diag_id)

        except Exception as exc:
            import logging
            logging.getLogger("digitalis").exception("JOB ERROR: %s", exc)
            update_job(job_id, "failed", error="L'analyse a échoué.")