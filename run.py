"""Lancement en développement : python run.py  (production : gunicorn "app:create_app()" derrière TLS)."""
import os

from app import create_app

app = create_app()
with app.app_context():
    from app.db import get_db
    from werkzeug.security import generate_password_hash
    from datetime import datetime, timezone
    import uuid

    db = get_db()
    if not db.execute("SELECT 1 FROM users LIMIT 1").fetchone():
        db.execute(
            "INSERT INTO users (id, email, role, password_hash, status, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            (
                str(uuid.uuid4()),
                "mamadoubabou022@gmail.com",
                "admin",
                generate_password_hash("ChangeMoi123!"),
                "active",
                datetime.now(timezone.utc).isoformat()
            )
        )
        db.commit()
if __name__ == "__main__":
    # Le serveur de développement n'est pas destiné à la production ; debug désactivé par défaut.
    app.run(host=os.environ.get("DIGITALIS_HOST", "127.0.0.1"), port=int(os.environ.get("PORT", 5000)),
            debug=os.environ.get("DIGITALIS_DEBUG") == "1")
