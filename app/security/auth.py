"""Authentification (JWT HS256), mots de passe (PBKDF2) et contrôle d'accès par rôle (RBAC) côté serveur."""
from __future__ import annotations

import functools
import time

import jwt
from flask import current_app, g, jsonify, request
from werkzeug.security import check_password_hash, generate_password_hash

ROLE_LEVEL = {"beginner": 1, "technician": 2, "admin": 3}
SCOPE_USER, SCOPE_COLLECTOR = "user", "collector"
SCOPE_VERIFY = "verify"  # lien de confirmation : ne donne accès à rien d'autre


def hash_password(pw: str) -> str:
    return generate_password_hash(pw, method="pbkdf2:sha256:600000")


def verify_password(pw_hash: str, pw: str) -> bool:
    return check_password_hash(pw_hash, pw)


def make_token(user_id: str, role: str, scope: str = SCOPE_USER, ttl: int | None = None) -> str:
    ttl = ttl or (current_app.config["ACCESS_TOKEN_TTL"] if scope == SCOPE_USER else current_app.config["COLLECTOR_TOKEN_TTL"])
    now = int(time.time())
    return jwt.encode({"sub": user_id, "role": role, "scope": scope, "iat": now, "exp": now + ttl},
                      current_app.config["SECRET_KEY"], algorithm="HS256")


def error(status: int, code: str, message: str):
    return jsonify({"error": {"code": code, "message": message}}), status


def require_auth(min_role: str = "beginner", scopes: tuple[str, ...] = (SCOPE_USER,)):
    """Décorateur : vérifie jeton, portée et rôle. Les rôles sont ceux de la base (pas ceux du jeton)."""
    def deco(fn):
        @functools.wraps(fn)
        def wrapper(*args, **kwargs):
            from app.db import get_db  # import tardif (contexte Flask)
            header = request.headers.get("Authorization", "")
            if not header.startswith("Bearer "):
                return error(401, "unauthenticated", "Authentification requise.")
            try:
                claims = jwt.decode(header[7:], current_app.config["SECRET_KEY"], algorithms=["HS256"])
            except jwt.PyJWTError:
                return error(401, "invalid_token", "Jeton invalide ou expiré.")
            if claims.get("scope") not in scopes:
                return error(403, "forbidden_scope", "Ce jeton n'autorise pas cette opération.")
            row = get_db().execute("SELECT id, email, role, status FROM users WHERE id = ?", (claims["sub"],)).fetchone()
            if row is None or row["status"] != "active":
                return error(401, "invalid_token", "Compte inconnu ou désactivé.")
            if ROLE_LEVEL[row["role"]] < ROLE_LEVEL[min_role]:
                return error(403, "forbidden", "Droits insuffisants.")
            g.user = dict(row)
            g.token_scope = claims["scope"]
            return fn(*args, **kwargs)
        return wrapper
    return deco
