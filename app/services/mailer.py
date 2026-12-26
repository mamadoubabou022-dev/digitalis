"""Envoi d'e-mails par l'API HTTPS de Brevo (les ports SMTP sont bloqués sur l'offre gratuite de Render)."""
from __future__ import annotations

import json
import urllib.request


def send_mail(api_key: str, sender: str, to: str, subject: str, text: str) -> None:
    body = json.dumps({"sender": {"name": "Digitalis", "email": sender}, "to": [{"email": to}],
                       "subject": subject, "textContent": text}).encode("utf-8")
    req = urllib.request.Request("https://api.brevo.com/v3/smtp/email", data=body, method="POST",
                                 headers={"api-key": api_key, "content-type": "application/json", "accept": "application/json"})
    with urllib.request.urlopen(req, timeout=15) as resp:  # noqa: S310 (URL fixe en https)
        resp.read()
