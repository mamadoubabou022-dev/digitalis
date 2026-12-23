# DIGITALIS — Skill

## Description
Agent de diagnostic de journaux Windows/Linux. Analyse les logs, détecte des incidents, corrèle les événements et génère un rapport avec preuves. Ne lance **jamais** de commandes automatiquement.

## URL publique
https://digitalis-8vi7.onrender.com

## Capacités
- Import de journaux JSON, XML, syslog, journald
- Application de 20 règles de sécurité
- Corrélation temporelle des événements
- Explication IA optionnelle (Groq) avec validation stricte
- Export PDF, CSV, Markdown, JSON
- Association de collecteurs distants via jeton temporaire

## API (exemples)
- `POST /api/auth/login` → connexion
- `GET /api/diagnostics` → liste des diagnostics
- `POST /api/log-imports` → import de journaux
- `POST /api/diagnostics` → génère un diagnostic
- `GET /healthz` → santé du service

## Sécurité
- Masquage des secrets actif et non désactivable
- Aucune commande exécutée par l'agent
- Validation stricte des sorties IA (`validate_ai_output`)
- En-têtes CSP, X-Frame-Options, Referrer-Policy

## Mode de repli
Si l'IA est indisponible ou renvoie une sortie invalide, DIGITALIS affiche le diagnostic par règles.