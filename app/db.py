"""Accès base de données (SQLite via la bibliothèque standard).

Le schéma suit le dictionnaire de données du dossier. Pour PostgreSQL + SQLAlchemy/Alembic, ces tables se
transposent directement ; ce module est la seule couche à remplacer.
"""
import json
import sqlite3
import uuid
from datetime import datetime, timedelta, timezone

from flask import current_app, g

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY, email TEXT UNIQUE NOT NULL, role TEXT NOT NULL DEFAULT 'beginner',
  password_hash TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'active', created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS log_imports (
  id TEXT PRIMARY KEY, owner_id TEXT NOT NULL REFERENCES users(id), source TEXT NOT NULL, filename TEXT,
  sha256 TEXT NOT NULL, os_family TEXT, detected_format TEXT, parser_version TEXT, status TEXT NOT NULL,
  event_count INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS log_events (
  id TEXT PRIMARY KEY, import_id TEXT NOT NULL REFERENCES log_imports(id) ON DELETE CASCADE, data TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS idx_events_import ON log_events(import_id);
CREATE TABLE IF NOT EXISTS diagnostics (
  id TEXT PRIMARY KEY, import_id TEXT NOT NULL REFERENCES log_imports(id) ON DELETE CASCADE,
  owner_id TEXT NOT NULL REFERENCES users(id), severity TEXT, summary TEXT, status TEXT,
  report TEXT NOT NULL, ai_used INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS remediations (
  id TEXT PRIMARY KEY, diagnostic_id TEXT NOT NULL REFERENCES diagnostics(id) ON DELETE CASCADE,
  catalog_id TEXT NOT NULL, risk TEXT NOT NULL, data TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS approvals (
  id TEXT PRIMARY KEY, remediation_id TEXT NOT NULL REFERENCES remediations(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL, decision TEXT NOT NULL, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS collectors (
  id TEXT PRIMARY KEY, owner_id TEXT NOT NULL REFERENCES users(id), hostname TEXT, os_family TEXT,
  version TEXT, status TEXT, last_seen TEXT);
CREATE TABLE IF NOT EXISTS audit_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT, user_id TEXT, action TEXT NOT NULL, target TEXT, detail TEXT, created_at TEXT NOT NULL);
  CREATE TABLE IF NOT EXISTS jobs (
  id TEXT PRIMARY KEY,
  owner_id TEXT NOT NULL REFERENCES users(id),
  status TEXT NOT NULL DEFAULT 'pending',
  result_id TEXT,
  error TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
"""


def now() -> str:
    return datetime.now(timezone.utc).isoformat()


def new_id() -> str:
    return str(uuid.uuid4())


def get_db() -> sqlite3.Connection:
    if "db" not in g:
        g.db = sqlite3.connect(current_app.config["DATABASE"])
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


def close_db(_exc=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    db = get_db()
    db.executescript(SCHEMA)
    db.commit()


def audit(user_id, action, target=None, detail=None):
    get_db().execute(
        "INSERT INTO audit_log(user_id, action, target, detail, created_at) VALUES (?,?,?,?,?)",
        (user_id, action, target, json.dumps(detail, ensure_ascii=False) if detail is not None else None, now()),
    )


def purge_expired(days: int) -> int:
    """Suppression des imports (et en cascade événements/diagnostics) plus vieux que la rétention."""
    cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
    db = get_db()
    cur = db.execute("DELETE FROM log_imports WHERE created_at < ?", (cutoff,))
    db.commit()
    return cur.rowcount
