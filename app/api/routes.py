"""API REST DIGITALIS. Chaque endpoint vérifie l'utilisateur ET l'appartenance de la ressource côté serveur."""
from __future__ import annotations
from app import limiter
import hashlib
import json
import os
import re
import sqlite3
import threading
from datetime import datetime, timedelta, timezone

import jwt
from flask import Blueprint, Response, current_app, g, jsonify, request

from app.db import audit, get_db, new_id, now, purge_expired
from app.security.auth import (SCOPE_COLLECTOR, SCOPE_USER, SCOPE_VERIFY, error, hash_password, make_token, require_auth, verify_password)
from app.services import parsers
from app.services.mailer import send_mail
from app.services.ai_adapter import run_ai
from app.services.diagnostic import build_diagnostic
from app.services.remediation import CATALOG
from app.services.report import EXPORTERS
from app.services.rules import RULES, RULESET_VERSION

bp = Blueprint("api", __name__, url_prefix="/api")

EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,255}\.[^@\s]{2,}$")
ALLOWED_EXT = {".log", ".txt", ".json", ".jsonl", ".xml", ".evtx"}
DIAG_QUOTA_PER_HOUR = 30


# ----------------------------------------------------------------------------- auth
@bp.post("/auth/register")
@limiter.limit("5 per minute")
def register():
    if not current_app.config["ALLOW_REGISTRATION"]:
        return error(403, "registration_disabled", "Inscription désactivée.")
    d = request.get_json(silent=True) or {}
    email, pw = str(d.get("email", "")).strip().lower(), str(d.get("password", ""))
    if not EMAIL_RE.match(email):
        return error(400, "invalid_email", "Adresse e-mail invalide.")
    if len(pw) < 10:
        return error(400, "weak_password", "Mot de passe trop court (10 caractères minimum).")
    cfg = current_app.config
    confirm = bool(cfg["BREVO_API_KEY"] and cfg["MAIL_FROM"])
    db = get_db()
    row = db.execute("SELECT id, status FROM users WHERE email = ?", (email,)).fetchone()
    pw_hash = hash_password(pw)
    if row is None:
        uid = new_id()
        try:
            db.execute("INSERT INTO users(id,email,role,password_hash,status,created_at) VALUES (?,?,?,?,?,?)",
                       (uid, email, "beginner", pw_hash, "pending" if confirm else "active", now()))
        except sqlite3.IntegrityError:
            return error(409, "email_taken", "Un compte existe déjà avec cet e-mail.")
    elif row["status"] == "pending" and confirm:  # nouvel essai : nouveau lien, l'ancien devient invalide
        uid = row["id"]
        db.execute("UPDATE users SET password_hash = ? WHERE id = ?", (pw_hash, uid))
    else:
        return error(409, "email_taken", "Un compte existe déjà avec cet e-mail.")
    audit(uid, "register", uid)
    db.commit()
    if confirm:
        token = make_token(uid, pw_hash[-16:], scope=SCOPE_VERIFY, ttl=24 * 3600)
        link = f"{cfg['PUBLIC_URL'].rstrip('/')}/?confirm={token}"
        try:
            send_mail(cfg["BREVO_API_KEY"], cfg["MAIL_FROM"], email, "Confirmez votre compte Digitalis",
                      f"Bonjour,\n\nPour activer votre compte Digitalis, ouvrez ce lien (valable 24 h) :\n{link}\n\n"
                      "Si vous n'êtes pas à l'origine de cette demande, ignorez ce message.")
        except OSError:
            current_app.logger.exception("Envoi de l'e-mail de confirmation impossible")
            return error(502, "mail_failed", "L'e-mail n'a pas pu être envoyé. Réessayez dans quelques minutes.")
    return jsonify({"id": uid, "email": email, "role": "beginner", "confirmation_required": confirm}), 201


@bp.post("/auth/confirm")
@limiter.limit("10 per minute")
def confirm_account():
    """Active un compte : il faut le lien reçu par e-mail ET le mot de passe choisi à l'inscription."""
    d = request.get_json(silent=True) or {}
    try:
        claims = jwt.decode(str(d.get("token", "")), current_app.config["SECRET_KEY"], algorithms=["HS256"])
    except jwt.PyJWTError:
        claims = {}
    db = get_db()
    row = db.execute("SELECT * FROM users WHERE id = ?", (claims.get("sub", ""),)).fetchone()
    if (claims.get("scope") != SCOPE_VERIFY or row is None or row["status"] != "pending"
            or claims.get("role") != row["password_hash"][-16:]):
        return error(400, "invalid_link", "Lien invalide, expiré ou déjà utilisé.")
    if not verify_password(row["password_hash"], str(d.get("password", ""))):
        return error(401, "bad_credentials", "Mot de passe incorrect.")
    db.execute("UPDATE users SET status = 'active' WHERE id = ?", (row["id"],))
    audit(row["id"], "confirm_email", row["id"])
    db.commit()
    return jsonify({"status": "active"})


@bp.post("/auth/login")
@limiter.limit("10 per minute")
def login():
    d = request.get_json(silent=True) or {}
    email, pw = str(d.get("email", "")).strip().lower(), str(d.get("password", ""))
    row = get_db().execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
    # Même message dans tous les cas d'échec : pas d'énumération de comptes.
    if row is None or row["status"] != "active" or not verify_password(row["password_hash"], pw):
        audit(None, "login_failed", email)
        get_db().commit()
        return error(401, "bad_credentials", "Identifiants incorrects.")
    audit(row["id"], "login", row["id"])
    get_db().commit()
    return jsonify({"access_token": make_token(row["id"], row["role"]), "token_type": "Bearer",
                    "user": {"id": row["id"], "email": row["email"], "role": row["role"]}})


@bp.get("/me")
@require_auth()
def me():
    return jsonify({"id": g.user["id"], "email": g.user["email"], "role": g.user["role"],
                    "ai_available": current_app.config["AI_PROVIDER"] != "none"})


# ----------------------------------------------------------------------------- démonstration publique
@bp.get("/demo/report")
@limiter.limit("30 per minute")
def demo_report():
    """Rapport d'exemple sans compte : fichier fixe du projet, règles seules, sans IA ni enregistrement."""
    path = os.path.join(current_app.root_path, "..", "samples", "windows_events.json")
    with open(path, encoding="utf-8") as f:
        _, events = parsers.parse_content(f.read(), filename="windows_events.json", os_hint=None, pasted=False)
    report = build_diagnostic(events)
    by_id = {e["event_id"]: e for e in events}
    for hyp in report["hypotheses"]:
        hyp["evidence"] = [by_id[i] for i in hyp["evidence_event_ids"] if i in by_id]
    return jsonify(report)


# ----------------------------------------------------------------------------- imports
def _decode(raw: bytes) -> str:
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):  # PowerShell écrit souvent en UTF-16
        try:
            return raw.decode("utf-16")
        except UnicodeDecodeError:
            pass
    try:
        return raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise parsers.ParseError("Encodage non reconnu : utilisez UTF-8 ou UTF-16.")


@bp.post("/log-imports")
@limiter.limit("30 per hour")
@require_auth(scopes=(SCOPE_USER, SCOPE_COLLECTOR))
def create_import():
    filename = None
    pasted = False
    os_hint = None
    source = "upload"
    if request.files.get("file"):
        f = request.files["file"]
        filename = (f.filename or "")[:200]
        ext = ("." + filename.rsplit(".", 1)[-1].lower()) if "." in filename else ""
        if ext not in ALLOWED_EXT:
            return error(415, "unsupported_type", f"Type de fichier non supporté ({ext or 'sans extension'}). "
                                                  f"Formats : {', '.join(sorted(ALLOWED_EXT))}.")
        raw = f.read()
        os_hint = request.form.get("os_hint")
    else:
        d = request.get_json(silent=True) or {}
        content = d.get("content")
        if not isinstance(content, str) or not content.strip():
            return error(400, "empty_content", "Fournissez un fichier ('file') ou un champ JSON 'content'.")
        if len(content) > current_app.config["MAX_PASTE_CHARS"]:
            return error(413, "too_large", "Extrait trop long.")
        raw = content.encode("utf-8")
        os_hint = d.get("os_hint")
        pasted = d.get("source", "paste") == "paste"
        source = "collector" if g.token_scope == SCOPE_COLLECTOR else ("paste" if pasted else "upload")
        filename = (d.get("filename") or None)
    if os_hint not in (None, "", "windows", "linux"):
        return error(400, "invalid_os", "os_hint doit valoir 'windows' ou 'linux'.")
    sha = hashlib.sha256(raw).hexdigest()  # empreinte du contenu ORIGINAL (intégrité/provenance)
    try:
        text = _decode(raw)
        fmt, events = parsers.parse_content(text, filename=filename, os_hint=os_hint or None, pasted=pasted)
    except parsers.ParseError as e:
        audit(g.user["id"], "import_rejected", None, {"reason": str(e)[:200], "sha256": sha})
        get_db().commit()
        return error(422, "unparsable", str(e))

    db = get_db()
    import_id = new_id()
    os_family = max({e["os_family"] for e in events}, key=lambda o: sum(1 for e in events if e["os_family"] == o))
    db.execute("INSERT INTO log_imports(id,owner_id,source,filename,sha256,os_family,detected_format,parser_version,status,event_count,created_at)"
               " VALUES (?,?,?,?,?,?,?,?,?,?,?)",
               (import_id, g.user["id"], source, filename, sha, os_family, fmt, parsers.PARSER_VERSION, "parsed", len(events), now()))
    db.executemany("INSERT INTO log_events(id,import_id,data) VALUES (?,?,?)",
                   [(e["event_id"], import_id, json.dumps(e, ensure_ascii=False)) for e in events])
    audit(g.user["id"], "import", import_id, {"format": fmt, "events": len(events), "sha256": sha})
    db.commit()
    stamps = sorted(e["timestamp_utc"] for e in events if e["timestamp_utc"])
    return jsonify({"import_id": import_id, "sha256": sha, "detected_format": fmt, "os_family": os_family,
                    "event_count": len(events), "period": {"from": stamps[0] if stamps else None, "to": stamps[-1] if stamps else None},
                    "masking": "active"}), 201


def _own_import(import_id: str):
    return get_db().execute("SELECT * FROM log_imports WHERE id = ? AND owner_id = ?", (import_id, g.user["id"])).fetchone()


def _events_of(import_id: str) -> list[dict]:
    rows = get_db().execute("SELECT data FROM log_events WHERE import_id = ?", (import_id,)).fetchall()
    return [json.loads(r["data"]) for r in rows]


# ----------------------------------------------------------------------------- diagnostics
@bp.post("/diagnostics")
@limiter.limit("30 per hour")
@require_auth()
def create_diagnostic():
    d = request.get_json(silent=True) or {}
    imp = _own_import(str(d.get("import_id", "")))
    if imp is None:
        return error(404, "not_found", "Import introuvable.")
    db = get_db()
    recent = db.execute("SELECT COUNT(*) c FROM diagnostics WHERE owner_id = ? AND created_at > ?",
                        (g.user["id"], (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat())).fetchone()["c"]
    if recent >= DIAG_QUOTA_PER_HOUR:
        return error(429, "quota_exceeded", "Quota horaire d'analyses atteint.")
    from app.services.jobs import create_job, run_diagnostic_job
    job_id = create_job(g.user["id"])
    threading.Thread(
    target=run_diagnostic_job,
    args=(job_id, imp["id"], bool(d.get("ai_consent")), current_app._get_current_object()),# type: ignore
    daemon=True,
).start()
    return jsonify({"job_id": job_id, "status": "pending"}), 202
@bp.get("/jobs/<job_id>")
@limiter.limit("120 per minute")
@require_auth()
def get_job_status(job_id):
        from app.services.jobs import get_job
        job = get_job(job_id, g.user["id"])
        if not job:
            return error(404, "not_found", "Job introuvable.")
        return jsonify(job)
def _load_report(diag_id: str) -> dict | None:
    db = get_db()
    row = db.execute("SELECT * FROM diagnostics WHERE id = ? AND owner_id = ?", (diag_id, g.user["id"])).fetchone()
    if row is None:
        return None
    report = json.loads(row["report"])
    report["id"] = row["id"]
    events = {e["event_id"]: e for e in _events_of(row["import_id"])}
    decisions = {r["remediation_id"]: r["decision"] for r in db.execute(
        "SELECT a.remediation_id, a.decision FROM approvals a JOIN remediations r ON r.id = a.remediation_id "
        "WHERE r.diagnostic_id = ? ORDER BY a.created_at", (diag_id,))}
    for h in report["hypotheses"]:
        h["evidence"] = [events[i] for i in h["evidence_event_ids"] if i in events]
        h["context"] = [events[i] for i in h["context_event_ids"] if i in events]
        for r in h["remediations"]:
            r["decision"] = decisions.get(r.get("remediation_id"))
            r["executed_by_digitalis"] = False  # invariant : DIGITALIS n'exécute jamais de commande
    return report


@bp.get("/diagnostics")
@require_auth()
def list_diagnostics():
    q = request.args.get("severity")
    sql = ("SELECT d.id, d.severity, d.summary, d.status, d.created_at, i.os_family, i.filename, i.event_count "
           "FROM diagnostics d JOIN log_imports i ON i.id = d.import_id WHERE d.owner_id = ?")
    params = [g.user["id"]]
    if q in ("critical", "error", "warning", "info"):
        sql += " AND d.severity = ?"
        params.append(q)
    rows = get_db().execute(sql + " ORDER BY d.created_at DESC LIMIT 200", params).fetchall()
    return jsonify([dict(r) for r in rows])


@bp.get("/diagnostics/<diag_id>")
@require_auth()
def get_diagnostic(diag_id):
    rep = _load_report(diag_id)
    return jsonify(rep) if rep else error(404, "not_found", "Diagnostic introuvable.")


@bp.post("/diagnostics/<diag_id>/ask")
@limiter.limit("10 per minute;40 per hour")
@require_auth()
def ask_about_report(diag_id):
    d = request.get_json(silent=True) or {}
    question = str(d.get("question") or "").strip()
    if not question or len(question) > 300:
        return error(400, "invalid_question", "Écrivez une question de 300 caractères au maximum.")
    if d.get("ai_consent") is not True:
        return error(400, "consent_required", "Cochez la case pour autoriser l'envoi à l'IA.")
    rep = _load_report(diag_id)
    if rep is None:
        return error(404, "not_found", "Diagnostic introuvable.")
    row = get_db().execute("SELECT import_id FROM diagnostics WHERE id = ?", (diag_id,)).fetchone()
    from app.services.ai_adapter import ask_ai
    answer = ask_ai(current_app.extensions.get("digitalis_ai"), rep, _events_of(row["import_id"]), question)
    if answer is None:
        return error(503, "ai_unavailable", "L'IA ne répond pas pour le moment. Réessayez dans un instant.")
    audit(g.user["id"], "ask_ai", diag_id)
    get_db().commit()
    return jsonify({"answer": answer})


@bp.get("/diagnostics/<diag_id>/evidence")
@require_auth()
def get_evidence(diag_id):
    rep = _load_report(diag_id)
    if rep is None:
        return error(404, "not_found", "Diagnostic introuvable.")
    return jsonify([{"hypothesis": h["title"], "rule_code": h["rule_code"], "events": h["evidence"], "context": h["context"]}
                    for h in rep["hypotheses"]])


# ----------------------------------------------------------------------------- remédiations
@bp.post("/remediations/<rem_id>/approval")
@require_auth()
def approve_remediation(rem_id):
    d = request.get_json(silent=True) or {}
    decision = d.get("decision")
    if decision not in ("accept", "refuse"):
        return error(400, "invalid_decision", "decision doit valoir 'accept' ou 'refuse'.")
    row = get_db().execute("SELECT r.* FROM remediations r JOIN diagnostics d ON d.id = r.diagnostic_id "
                           "WHERE r.id = ? AND d.owner_id = ?", (rem_id, g.user["id"])).fetchone()
    if row is None:
        return error(404, "not_found", "Remédiation introuvable.")
    if row["risk"] == "high":  # défense en profondeur : exclu du MVP
        return error(403, "out_of_scope", "Action à risque élevé : hors périmètre, intervention experte requise.")
    if decision == "accept" and row["risk"] == "medium" and d.get("confirm_risk") is not True:
        return error(400, "confirmation_required", "Action à risque moyen : confirmez explicitement (confirm_risk=true) après lecture du retour arrière.")
    get_db().execute("INSERT INTO approvals(id,remediation_id,user_id,decision,created_at) VALUES (?,?,?,?,?)",
                     (new_id(), rem_id, g.user["id"], decision, now()))
    audit(g.user["id"], f"remediation_{decision}", rem_id, {"catalog_id": row["catalog_id"]})
    get_db().commit()
    rem = json.loads(row["data"])
    return jsonify({"remediation_id": rem_id, "decision": decision, "executed_by_digitalis": False,
                    "message": ("Décision enregistrée. DIGITALIS n'exécute pas la commande : copiez-la et lancez-la vous-même, "
                                "puis ré-importez les journaux pour vérifier." if decision == "accept" else "Remédiation refusée."),
                    "command": rem["command"] if decision == "accept" else None})


# ----------------------------------------------------------------------------- export, bibliothèque
@bp.get("/reports/<diag_id>/export")
@require_auth()
def export_report(diag_id):
    fmt = request.args.get("format", "pdf")
    if fmt not in EXPORTERS:
        return error(400, "invalid_format", "Formats : pdf, csv, json, md.")
    rep = _load_report(diag_id)
    if rep is None:
        return error(404, "not_found", "Diagnostic introuvable.")
    fn, mime, ext = EXPORTERS[fmt]
    try:
        body = fn(rep)
    except ImportError:
        return error(501, "export_unavailable", "Export PDF indisponible (reportlab non installé).")
    audit(g.user["id"], "export", diag_id, {"format": fmt})
    get_db().commit()
    return Response(body, mimetype=mime.split(";")[0], headers={
        "Content-Disposition": f'attachment; filename="digitalis-{diag_id[:8]}.{ext}"', "Content-Type": mime})


@bp.get("/rules")
@require_auth()
def rules_library():
    return jsonify({"ruleset_version": RULESET_VERSION, "rules": [
        {"code": r.code, "version": r.version, "title": r.title, "severity": r.severity, "os": list(r.os),
         "cause": r.cause, "checks": list(r.checks), "references": list(r.references),
         "remediations": [{"id": i, "title": CATALOG[i]["title"], "risk": CATALOG[i]["risk"]} for i in r.remediation_ids if i in CATALOG]}
        for r in RULES]})


# ----------------------------------------------------------------------------- collecteurs
@bp.post("/collectors/pair")
@require_auth()
def pair_collector():
    """Émet un jeton de paire court (1 h), limité à l'import de journaux et au heartbeat."""
    tok = make_token(g.user["id"], g.user["role"], scope=SCOPE_COLLECTOR)
    audit(g.user["id"], "collector_pair", None)
    get_db().commit()
    return jsonify({"collector_token": tok, "expires_in": current_app.config["COLLECTOR_TOKEN_TTL"]}), 201


@bp.post("/collectors/heartbeat")
@require_auth(scopes=(SCOPE_COLLECTOR,))
def heartbeat():
    d = request.get_json(silent=True) or {}
    host = str(d.get("hostname", ""))[:100]
    osf = d.get("os_family") if d.get("os_family") in ("windows", "linux") else None
    db = get_db()
    row = db.execute("SELECT id FROM collectors WHERE owner_id = ? AND hostname = ?", (g.user["id"], host)).fetchone()
    if row:
        db.execute("UPDATE collectors SET last_seen=?, status='active', version=?, os_family=? WHERE id=?",
                   (now(), str(d.get("version", ""))[:20], osf, row["id"]))
        cid = row["id"]
    else:
        cid = new_id()
        db.execute("INSERT INTO collectors(id,owner_id,hostname,os_family,version,status,last_seen) VALUES (?,?,?,?,?,?,?)",
                   (cid, g.user["id"], host, osf, str(d.get("version", ""))[:20], "active", now()))
    db.commit()
    return jsonify({"collector_id": cid, "status": "active"})


@bp.get("/collectors")
@require_auth()
def list_collectors():
    rows = get_db().execute("SELECT id,hostname,os_family,version,status,last_seen FROM collectors WHERE owner_id = ?", (g.user["id"],))
    return jsonify([dict(r) for r in rows])


# ----------------------------------------------------------------------------- administration
@bp.get("/admin/users")
@require_auth("admin")
def admin_users():
    rows = get_db().execute("SELECT id,email,role,status,created_at FROM users ORDER BY created_at").fetchall()
    return jsonify([dict(r) for r in rows])


@bp.post("/admin/users/<uid>/role")
@require_auth("admin")
def admin_set_role(uid):
    role = (request.get_json(silent=True) or {}).get("role")
    if role not in ("beginner", "technician", "admin"):
        return error(400, "invalid_role", "Rôle invalide.")
    cur = get_db().execute("UPDATE users SET role = ? WHERE id = ?", (role, uid))
    if cur.rowcount == 0:
        return error(404, "not_found", "Utilisateur introuvable.")
    audit(g.user["id"], "set_role", uid, {"role": role})
    get_db().commit()
    return jsonify({"id": uid, "role": role})


@bp.post("/admin/purge")
@require_auth("admin")
def admin_purge():
    n = purge_expired(current_app.config["RETENTION_DAYS"])
    audit(g.user["id"], "purge", None, {"deleted_imports": n})
    get_db().commit()
    return jsonify({"deleted_imports": n, "retention_days": current_app.config["RETENTION_DAYS"]})


@bp.delete("/log-imports/<import_id>")
@require_auth()
def delete_import(import_id):
    """Suppression à la demande de l'utilisateur (événements et diagnostics associés en cascade)."""
    if _own_import(import_id) is None:
        return error(404, "not_found", "Import introuvable.")
    get_db().execute("DELETE FROM log_imports WHERE id = ?", (import_id,))
    audit(g.user["id"], "delete_import", import_id)
    get_db().commit()
    return "", 204
