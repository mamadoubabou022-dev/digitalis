"""DIGITALIS — agent de diagnostic de journaux Windows/Linux (application factory Flask)."""
from __future__ import annotations

import logging

import click
from flask import Flask, jsonify, request, send_from_directory
from werkzeug.middleware.proxy_fix import ProxyFix

from app.config import Config
from app.db import close_db, get_db, init_db, new_id, now
from app.security.auth import hash_password
from app.services.ai_adapter import default_adapter
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
limiter = Limiter(
    key_func=get_remote_address,
    storage_uri="memory://",
    strategy="fixed-window",
)
def create_app(overrides: dict | None = None, ai_adapter=None) -> Flask:
    app = Flask(__name__, static_folder="static", static_url_path="/static")
    # Derrière le proxy de l'hébergeur : limiter par adresse du visiteur, pas par celle du proxy.
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1)  # type: ignore[method-assign]
    static_folder = app.static_folder
    if static_folder is None:
        raise RuntimeError("Le dossier des fichiers statiques doit être configuré.")
    app.config.from_object(Config)
    app.config["RATELIMIT_DEFAULT"] = "200 per hour"
    limiter.init_app(app)
    app.extensions["limiter"] = limiter
    if overrides:
        app.config.update(overrides)
    if app.config.get("SECRET_KEY_IS_EPHEMERAL") and not app.config.get("TESTING"):
        logging.getLogger("digitalis").warning(
            "DIGITALIS_SECRET_KEY non défini : clé éphémère (les sessions seront invalidées au redémarrage).")
    app.extensions["digitalis_ai"] = ai_adapter if ai_adapter is not None else default_adapter(app.config["AI_PROVIDER"])
    app.teardown_appcontext(close_db)

    from app.api.routes import bp
    app.register_blueprint(bp)

    with app.app_context():
        init_db()

    @app.after_request
    def security_headers(resp):
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        resp.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        resp.headers["X-XSS-Protection"] = "0"
        resp.headers["Content-Security-Policy"] = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self';connect-src 'self';object-src 'none'; base-uri 'self'; frame-ancestors 'none'"
        if resp.mimetype == "application/json":
            resp.headers["Cache-Control"] = "no-store"
        return resp

    @app.get("/")
    def index():
        return send_from_directory(static_folder, "index.html")
    @app.get("/architecture")
    def architecture():
            return send_from_directory(static_folder, "architecture.html")
    @app.get("/mentions-legales")
    def legal():
        return send_from_directory(static_folder, "mentions-legales.html")

    @app.get("/confidentialite")
    def privacy():
        return send_from_directory(static_folder, "confidentialite.html")

    @app.get("/robots.txt")
    def robots():
        return (f"User-agent: *\nAllow: /\nDisallow: /api/\nSitemap: {request.url_root}sitemap.xml\n",
                200, {"Content-Type": "text/plain; charset=utf-8"})

    @app.get("/sitemap.xml")
    def sitemap():
        urls = "".join(f"<url><loc>{request.url_root}{p}</loc></url>" for p in ("", "mentions-legales", "confidentialite"))
        return (f'<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">{urls}</urlset>',
                200, {"Content-Type": "application/xml"})

    @app.get("/healthz")
    @app.get("/health")
    def health():
        return jsonify({"status": "ok"})
    @app.get("/api/demo/sample")
    def demo_sample():
        import os
        path = os.path.join(app.root_path, "..", "samples", "windows_events.json")
        if not os.path.exists(path):
            return jsonify({"error": "sample introuvable"}), 404
        with open(path, "r", encoding="utf-8") as f:
            return f.read(), 200, {"Content-Type": "application/json"}
    # Erreurs structurées, sans stack trace ni secret.
    @app.errorhandler(413)
    def too_large(_e):
        del _e
        return jsonify({"error": {"code": "too_large", "message": "Fichier trop volumineux."}}), 413

    @app.errorhandler(404)
    def not_found(_e):
        del _e
        return jsonify({"error": {"code": "not_found", "message": "Ressource introuvable."}}), 404

    @app.errorhandler(405)
    def bad_method(_e):
        del _e
        return jsonify({"error": {"code": "method_not_allowed", "message": "Méthode non autorisée."}}), 405

    @app.errorhandler(429)
    def ratelimit_handler(e):
        return jsonify({
            "error": {
                "code": "rate_limit_exceeded",
                "message": f"Trop de requêtes : {e.description}"
            }
        }), 429


    @app.errorhandler(Exception)
    def unhandled(e):
        from werkzeug.exceptions import HTTPException
        if isinstance(e, HTTPException):
            return jsonify({"error": {"code": e.name.lower().replace(" ", "_"), "message": e.description}}), e.code or 500
        app.logger.exception("Erreur interne")
        return jsonify({"error": {"code": "internal_error", "message": "Erreur interne."}}), 500

    @app.cli.command("create-user")
    @click.argument("email")
    @click.option("--role", type=click.Choice(["beginner", "technician", "admin"]), default="admin")
    @click.password_option()
    def create_user(email, role, password):
        """Crée un compte (utile pour le premier administrateur)."""
        get_db().execute("INSERT INTO users(id,email,role,password_hash,status,created_at) VALUES (?,?,?,?,?,?)",
                         (new_id(), email.lower(), role, hash_password(password), "active", now()))
        get_db().commit()
        click.echo(f"Compte {email} ({role}) créé.")

    return app
