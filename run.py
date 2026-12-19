"""Lancement en développement : python run.py  (production : gunicorn "app:create_app()" derrière TLS)."""
import os

from app import create_app

app = create_app()

if __name__ == "__main__":
    # Le serveur de développement n'est pas destiné à la production ; debug désactivé par défaut.
    app.run(host=os.environ.get("DIGITALIS_HOST", "127.0.0.1"), port=int(os.environ.get("PORT", 5000)),
            debug=os.environ.get("DIGITALIS_DEBUG") == "1")
