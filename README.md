# DIGITALIS — MVP

Agent de diagnostic de journaux Windows/Linux : import / copier-coller / collecteur local → masquage → normalisation →
règles + corrélation → (IA optionnelle validée) → rapport avec preuves → validation humaine. **Aucune commande n'est jamais exécutée par DIGITALIS.**

## Lancer
```bash
pip install -r requirements.txt
export DIGITALIS_SECRET_KEY="$(python3 -c 'import secrets;print(secrets.token_urlsafe(48))')"   # obligatoire hors dev
export DIGITALIS_AI_PROVIDER=none      # none | mock (démo hors ligne) | anthropic (ANTHROPIC_API_KEY requise)
python run.py                          # http://127.0.0.1:5000
flask --app run create-user admin@example.org --role admin   # premier administrateur (les inscriptions créent des « beginner »)
pytest -q                              # 74 tests
```
Démo : créez un compte, importez un fichier de `samples/` (linux_journal.jsonl, linux_syslog.log, windows_events.json, windows_events.xml).

## Collecteur local (lecture seule)
```bash
python collector/collector.py status --json
python collector/collector.py collect --source system --limit 200 --output events.json
# envoi : générez un jeton dans l'interface (Systèmes & collecteurs), puis
python collector/collector.py collect --source system --send https://serveur --token <jeton>
```
Commandes en liste blanche, `shell=False`, pas de sudo/élévation, secrets masqués avant écriture/envoi, confirmation avant envoi.

## Écarts assumés par rapport au dossier
- **Base** : SQLite (stdlib) au lieu de PostgreSQL + SQLAlchemy/Alembic. Le schéma suit le dictionnaire de données ; `app/db.py` est la seule couche à remplacer.
- **Interface** : JavaScript natif servi par Flask au lieu d'Angular (pas d'accès réseau pour installer npm/Angular ici). Les écrans correspondent aux maquettes ; l'API REST est prête pour un front Angular.
- **EVTX binaire** : non parsé (refusé avec message clair). Utilisez l'export XML/JSON ou le collecteur ; extension prévue via `python-evtx`.
- **Journaux bruts** : non conservés. On stocke l'empreinte SHA-256 de l'original et les événements expurgés (rétention configurable, `POST /api/admin/purge`, suppression par l'utilisateur).
- **Confiance** : qualitative, non calibrée. Les 20 règles sont un point de départ à enrichir et à évaluer sur un corpus étiqueté.
- **Production** : servir derrière TLS (gunicorn + reverse proxy), définir `DIGITALIS_SECRET_KEY`, ajouter limitation de débit sur `/auth/login`.
