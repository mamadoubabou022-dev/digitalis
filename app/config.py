import os
import secrets


class Config:
    # Secret de signature des jetons : à fournir via l'environnement en dehors du développement.
    SECRET_KEY = os.environ.get("DIGITALIS_SECRET_KEY") or secrets.token_urlsafe(48)
    SECRET_KEY_IS_EPHEMERAL = "DIGITALIS_SECRET_KEY" not in os.environ
    DATABASE = os.environ.get("DIGITALIS_DB", os.path.join(os.path.dirname(os.path.dirname(__file__)), "digitalis.db"))
    MAX_CONTENT_LENGTH = int(os.environ.get("DIGITALIS_MAX_UPLOAD_BYTES", 5 * 1024 * 1024))  # 5 Mo
    MAX_PASTE_CHARS = 200_000
    ACCESS_TOKEN_TTL = 8 * 3600
    COLLECTOR_TOKEN_TTL = 3600
    RETENTION_DAYS = int(os.environ.get("DIGITALIS_RETENTION_DAYS", 30))
    # IA : "none" (défaut), "mock", "anthropic", "gemini", "groq" ou "ollama"
    AI_PROVIDER = os.environ.get("DIGITALIS_AI_PROVIDER", "none")
    ALLOW_REGISTRATION = os.environ.get("DIGITALIS_ALLOW_REGISTRATION", "1") == "1"
    TESTING = False
    # Confirmation d'inscription par e-mail : active dès que la clé et l'expéditeur sont renseignés.
    BREVO_API_KEY = os.environ.get("BREVO_API_KEY", "")
    MAIL_FROM = os.environ.get("DIGITALIS_MAIL_FROM", "")
    PUBLIC_URL = os.environ.get("DIGITALIS_PUBLIC_URL") or os.environ.get("RENDER_EXTERNAL_URL") or "http://127.0.0.1:5000"
