"""Lancement en développement : python run.py  (production : gunicorn "app:create_app()" derrière TLS)."""
import os

from app import create_app
from app.db import get_db, new_id, now
from app.security.auth import hash_password, verify_password

app = create_app()


def setup_admin() -> None:
    """Crée ou met à jour l'administrateur à partir des variables d'environnement, jamais du code."""
    email = os.environ.get("DIGITALIS_ADMIN_EMAIL", "").strip().lower()
    password = os.environ.get("DIGITALIS_ADMIN_PASSWORD", "")
    db = get_db()
    # Ancien mot de passe par défaut, publié sur GitHub : tout compte qui l'utilise encore est désactivé.
    for row in db.execute("SELECT id, password_hash FROM users WHERE role = 'admin'").fetchall():
        if verify_password(row["password_hash"], "ChangeMoi123!"):
            db.execute("UPDATE users SET status = 'disabled' WHERE id = ?", (row["id"],))
    if email and len(password) >= 10:
        db.execute(
            "INSERT INTO users (id, email, role, password_hash, status, created_at) VALUES (?, ?, 'admin', ?, 'active', ?) "
            "ON CONFLICT(email) DO UPDATE SET role = 'admin', status = 'active', password_hash = excluded.password_hash",
            (new_id(), email, hash_password(password), now()),
        )
    db.commit()


with app.app_context():
    setup_admin()

if __name__ == "__main__":
    # Le serveur de développement n'est pas destiné à la production ; debug désactivé par défaut.
    app.run(host=os.environ.get("DIGITALIS_HOST", "127.0.0.1"), port=int(os.environ.get("PORT", 5000)),
            debug=os.environ.get("DIGITALIS_DEBUG") == "1")
