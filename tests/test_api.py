import io
import json
import time

import pytest

from tests.conftest import register_and_login, sample


def _import_text(client, auth, text, **extra):
    return client.post("/api/log-imports", headers=auth, json={"content": text, "source": "paste", **extra})


def _diagnose(client, auth, import_id, **diag_kw):
    r = client.post("/api/diagnostics", headers=auth, json={"import_id": import_id, **diag_kw})
    assert r.status_code == 202, r.get_json()
    for _ in range(200):
        job = client.get(f"/api/jobs/{r.get_json()['job_id']}", headers=auth).get_json()
        if job["status"] in ("done", "failed"):
            break
        time.sleep(0.05)
    assert job["status"] == "done", job
    return client.get(f"/api/diagnostics/{job['result_id']}", headers=auth).get_json()


def _full_run(client, auth, name="linux_journal.jsonl", **diag_kw):
    imp = _import_text(client, auth, sample(name)).get_json()
    return imp, _diagnose(client, auth, imp["import_id"], **diag_kw)


# ---------------------------------------------------------------- auth
def test_requires_authentication(client):
    for path in ("/api/me", "/api/diagnostics", "/api/rules", "/api/collectors"):
        assert client.get(path).status_code == 401


def test_register_login_and_weak_password(client):
    assert client.post("/api/auth/register", json={"email": "x@e.org", "password": "short"}).status_code == 400
    assert client.post("/api/auth/register", json={"email": "bad", "password": "long-enough-pw"}).status_code == 400
    assert client.post("/api/auth/register", json={"email": "x@e.org", "password": "long-enough-pw"}).status_code == 201
    assert client.post("/api/auth/register", json={"email": "x@e.org", "password": "long-enough-pw"}).status_code == 409
    assert client.post("/api/auth/login", json={"email": "x@e.org", "password": "nope-nope-nope"}).status_code == 401


def test_invalid_token_rejected(client):
    r = client.get("/api/me", headers={"Authorization": "Bearer abc.def.ghi"})
    assert r.status_code == 401


def test_admin_endpoints_forbidden_for_beginner(client, auth):
    assert client.get("/api/admin/users", headers=auth).status_code == 403
    assert client.post("/api/admin/purge", headers=auth).status_code == 403


# ---------------------------------------------------------------- AC-01 / AC-02 ingestion
def test_ac01_import_file_hash_computed(client, auth):
    data = sample("linux_syslog.log").encode()
    r = client.post("/api/log-imports", headers=auth, data={"file": (io.BytesIO(data), "syslog.log")}, content_type="multipart/form-data")
    assert r.status_code == 201
    import hashlib
    assert r.get_json()["sha256"] == hashlib.sha256(data).hexdigest()


def test_ac02_unsupported_format_clear_error_and_no_ai(client, auth, ai):
    r = client.post("/api/log-imports", headers=auth, data={"file": (io.BytesIO(b"MZ\x90\x00"), "x.exe")}, content_type="multipart/form-data")
    assert r.status_code == 415 and r.get_json()["error"]["code"] == "unsupported_type"
    r = client.post("/api/log-imports", headers=auth, data={"file": (io.BytesIO(b"ElfFile\x00\x00"), "Sys.evtx")}, content_type="multipart/form-data")
    assert r.status_code == 422 and "EVTX" in r.get_json()["error"]["message"]
    assert ai.calls == 0


def test_oversized_upload_rejected(client, auth):
    big = b"x" * 300_000  # limite de test : 200 000
    r = client.post("/api/log-imports", headers=auth, data={"file": (io.BytesIO(big), "big.log")}, content_type="multipart/form-data")
    assert r.status_code == 413


def test_utf16_powershell_export_supported(client, auth):
    raw = sample("windows_events.json").encode("utf-16")
    r = client.post("/api/log-imports", headers=auth, data={"file": (io.BytesIO(raw), "ev.json")}, content_type="multipart/form-data")
    assert r.status_code == 201 and r.get_json()["os_family"] == "windows"


def test_unknown_encoding_controlled_error(client, auth):
    r = client.post("/api/log-imports", headers=auth, data={"file": (io.BytesIO(b"2026-12-18 09:00:00 ERROR caf\xe9 \x80\x81 timeout"), "x.log")}, content_type="multipart/form-data")
    assert r.status_code == 422


# ---------------------------------------------------------------- AC-03/04 analyse
def test_ac03_ac04_report_has_severity_hypothesis_evidence_confidence(client, auth):
    _, rep = _full_run(client, auth)
    assert rep["severity"] == "critical" and rep["status"] == "rules_matched"
    h = rep["hypotheses"][0]
    assert h["evidence"] and h["confidence"] in ("low", "medium", "high") and h["confidence_reason"]
    assert all(e["timestamp_utc"] and e["event_id"] for e in h["evidence"])
    assert rep["limitations"]


def test_stored_events_are_redacted(client, auth, app):
    _full_run(client, auth)
    with app.app_context():
        from app.db import get_db
        blob = " ".join(r["data"] for r in get_db().execute("SELECT data FROM log_events"))
    assert "SuperSecret123" not in blob and "bob@example.com" not in blob


# ---------------------------------------------------------------- AC-05 consentement IA
def test_ac05_no_consent_no_ai_call(client, auth, ai):
    _, rep = _full_run(client, auth)
    assert ai.calls == 0 and rep["ai_explanation"] is None and rep["ai_consent"] is False


def test_ai_with_consent_is_called_with_redacted_context(client, auth, ai):
    _, rep = _full_run(client, auth, ai_consent=True)
    assert ai.calls == 1 and rep["ai_explanation"] and rep["ai_explanation"]["notice"]
    assert "SuperSecret123" not in json.dumps(ai.last_payload)


def test_ai_failure_keeps_rule_based_diagnostic(client, auth, app):
    class Boom:
        name = "boom"
        def explain(self, p): raise TimeoutError()
    app.extensions["digitalis_ai"] = Boom()
    _, rep = _full_run(client, auth, ai_consent=True)
    assert rep["hypotheses"] and rep["ai_explanation"] is None and "indisponible" in rep["ai_note"]


def test_ai_provider_none_is_handled(client, auth, app):
    app.extensions["digitalis_ai"] = None
    _, rep = _full_run(client, auth, ai_consent=True)
    assert rep["ai_explanation"] is None and rep["hypotheses"]


# ---------------------------------------------------------------- AC-06 remédiation
def _first_rem(rep, risk=None):
    for h in rep["hypotheses"]:
        for r in h["remediations"]:
            if risk is None or r["risk"] == risk:
                return r
    raise AssertionError("pas de remédiation")


def test_ac06_no_execution_and_decision_recorded(client, auth):
    _, rep = _full_run(client, auth)
    low = _first_rem(rep, "low")
    assert low["decision"] is None and low["executed_by_digitalis"] is False
    r = client.post(f"/api/remediations/{low['remediation_id']}/approval", headers=auth, json={"decision": "accept"})
    assert r.status_code == 200 and r.get_json()["executed_by_digitalis"] is False and r.get_json()["command"]
    again = client.get(f"/api/diagnostics/{rep['id']}", headers=auth).get_json()
    assert next(x for h in again["hypotheses"] for x in h["remediations"] if x["remediation_id"] == low["remediation_id"])["decision"] == "accept"


def test_medium_risk_requires_explicit_confirmation(client, auth):
    _, rep = _full_run(client, auth)
    med = _first_rem(rep, "medium")
    rid = med["remediation_id"]
    r = client.post(f"/api/remediations/{rid}/approval", headers=auth, json={"decision": "accept"})
    assert r.status_code == 400 and r.get_json()["error"]["code"] == "confirmation_required"
    r = client.post(f"/api/remediations/{rid}/approval", headers=auth, json={"decision": "accept", "confirm_risk": True})
    assert r.status_code == 200
    # un refus ne demande pas de confirmation
    r = client.post(f"/api/remediations/{rid}/approval", headers=auth, json={"decision": "refuse"})
    assert r.status_code == 200 and r.get_json()["command"] is None


def test_invalid_decision(client, auth):
    _, rep = _full_run(client, auth)
    rid = _first_rem(rep)["remediation_id"]
    assert client.post(f"/api/remediations/{rid}/approval", headers=auth, json={"decision": "run"}).status_code == 400


# ---------------------------------------------------------------- AC-07 isolation entre comptes
def test_ac07_other_account_cannot_access_anything(client, auth):
    imp, rep = _full_run(client, auth)
    other = register_and_login(client, "b@example.org")
    rid = _first_rem(rep)["remediation_id"]
    assert client.get(f"/api/diagnostics/{rep['id']}", headers=other).status_code == 404
    assert client.get(f"/api/diagnostics/{rep['id']}/evidence", headers=other).status_code == 404
    assert client.get(f"/api/reports/{rep['id']}/export?format=csv", headers=other).status_code == 404
    assert client.post("/api/diagnostics", headers=other, json={"import_id": imp["import_id"]}).status_code == 404
    assert client.post(f"/api/remediations/{rid}/approval", headers=other, json={"decision": "accept"}).status_code == 404
    assert client.delete(f"/api/log-imports/{imp['import_id']}", headers=other).status_code == 404
    assert client.get("/api/diagnostics", headers=other).get_json() == []
    # le propriétaire garde l'accès
    assert client.get(f"/api/diagnostics/{rep['id']}", headers=auth).status_code == 200


# ---------------------------------------------------------------- AC-08 export
def test_ac08_exports_consistent_with_report(client, auth):
    _, rep = _full_run(client, auth, name="windows_events.json")
    n_evidence = sum(len(h["evidence"]) for h in rep["hypotheses"])
    csv_r = client.get(f"/api/reports/{rep['id']}/export?format=csv", headers=auth)
    assert csv_r.status_code == 200 and len(csv_r.data.decode("utf-8-sig").strip().splitlines()) == n_evidence + 1
    assert json.loads(client.get(f"/api/reports/{rep['id']}/export?format=json", headers=auth).data)["id"] == rep["id"]
    assert b"Hypoth" in client.get(f"/api/reports/{rep['id']}/export?format=md", headers=auth).data
    pdf = client.get(f"/api/reports/{rep['id']}/export?format=pdf", headers=auth)
    assert pdf.status_code == 200 and pdf.data.startswith(b"%PDF")
    assert client.get(f"/api/reports/{rep['id']}/export?format=exe", headers=auth).status_code == 400


def test_csv_formula_injection_neutralized(client, auth):
    imp = _import_text(client, auth, "2026-12-18 09:00:00 ERROR =HYPERLINK(\"http://evil\") timeout").get_json()
    rep = _diagnose(client, auth, imp["import_id"])
    body = client.get(f"/api/reports/{rep['id']}/export?format=csv", headers=auth).data.decode("utf-8-sig")
    assert ",=HYPERLINK" not in body


# ---------------------------------------------------------------- historique, suppression, bibliothèque
def test_history_filter_delete_and_library(client, auth):
    imp, rep = _full_run(client, auth)
    hist = client.get("/api/diagnostics", headers=auth).get_json()
    assert len(hist) == 1 and hist[0]["id"] == rep["id"]
    assert client.get("/api/diagnostics?severity=info", headers=auth).get_json() == []
    assert client.delete(f"/api/log-imports/{imp['import_id']}", headers=auth).status_code == 204
    assert client.get(f"/api/diagnostics/{rep['id']}", headers=auth).status_code == 404
    lib = client.get("/api/rules", headers=auth).get_json()
    assert lib["rules"] and all("code" in r for r in lib["rules"])


# ---------------------------------------------------------------- collecteur
def test_collector_token_is_scoped(client, auth):
    tok = client.post("/api/collectors/pair", headers=auth).get_json()["collector_token"]
    ch = {"Authorization": "Bearer " + tok}
    assert client.post("/api/collectors/heartbeat", headers=ch, json={"hostname": "pc1", "os_family": "linux", "version": "1"}).status_code == 200
    assert client.post("/api/log-imports", headers=ch, json={"content": sample("linux_syslog.log"), "source": "collector"}).status_code == 201
    # un jeton collecteur ne peut ni lire les diagnostics, ni lancer d'analyse, ni approuver
    assert client.get("/api/diagnostics", headers=ch).status_code == 403
    assert client.post("/api/diagnostics", headers=ch, json={"import_id": "x"}).status_code == 403
    assert client.get("/api/me", headers=ch).status_code == 403
    # un jeton utilisateur ne peut pas faire de heartbeat de collecteur
    assert client.post("/api/collectors/heartbeat", headers=auth, json={}).status_code == 403
    assert client.get("/api/collectors", headers=auth).get_json()[0]["hostname"] == "pc1"


# ---------------------------------------------------------------- robustesse des erreurs
def test_errors_are_structured_without_stacktrace(client, auth):
    r = client.post("/api/diagnostics", headers=auth, data="not json", content_type="application/json")
    assert r.status_code == 404 and "Traceback" not in r.get_data(as_text=True)
    r = client.get("/api/does-not-exist")
    assert r.status_code == 404 and r.get_json()["error"]["code"] == "not_found"


def test_security_headers_present(client):
    r = client.get("/")
    assert r.headers["X-Content-Type-Options"] == "nosniff" and "script-src 'self'" in r.headers["Content-Security-Policy"]


def test_ai_receives_events_in_chronological_order(client, auth, ai):
    _full_run(client, auth, name="windows_events.json", ai_consent=True)
    stamps = [e["timestamp_utc"] for e in ai.last_payload["events"]]
    assert stamps == sorted(stamps)


def test_public_demo_report_stores_nothing_and_calls_no_ai(client, ai, app):
    r = client.get("/api/demo/report")
    assert r.status_code == 200 and r.get_json()["hypotheses"][0]["evidence"]
    assert "[MASQUÉ]" in r.get_data(as_text=True) or "MASQU" in r.get_data(as_text=True)
    assert ai.calls == 0
    with app.app_context():
        from app.db import get_db
        assert get_db().execute("SELECT COUNT(*) c FROM diagnostics").fetchone()["c"] == 0


def test_email_confirmation_required_before_login(client, app, monkeypatch):
    sent = []
    monkeypatch.setattr("app.api.routes.send_mail", lambda *a: sent.append(a))
    app.config.update(BREVO_API_KEY="k", MAIL_FROM="x@e.org", PUBLIC_URL="https://d.example")
    creds = {"email": "new@e.org", "password": "long-enough-pw"}
    r = client.post("/api/auth/register", json=creds)
    assert r.status_code == 201 and r.get_json()["confirmation_required"]
    assert client.post("/api/auth/login", json=creds).status_code == 401
    token = sent[0][4].split("?confirm=")[1].split()[0]
    assert client.get("/api/me", headers={"Authorization": "Bearer " + token}).status_code == 403
    assert client.post("/api/auth/confirm", json={"token": token, "password": "wrong-password"}).status_code == 401
    assert client.post("/api/auth/confirm", json={"token": token, "password": creds["password"]}).status_code == 200
    assert client.post("/api/auth/login", json=creds).status_code == 200
    assert client.post("/api/auth/confirm", json={"token": token, "password": creds["password"]}).status_code == 400


def test_pages_publiques_et_referencement():
    from app import create_app
    client = create_app({"TESTING": True, "DATABASE": ":memory:"}).test_client()
    for path in ("/mentions-legales", "/confidentialite", "/robots.txt", "/sitemap.xml", "/static/favicon.svg"):
        assert client.get(path).status_code == 200, path


def test_question_a_l_ia_exige_un_compte():
    from app import create_app
    client = create_app({"TESTING": True, "DATABASE": ":memory:"}).test_client()
    assert client.post("/api/diagnostics/x/ask", json={"question": "Est-ce grave ?", "ai_consent": True}).status_code == 401
