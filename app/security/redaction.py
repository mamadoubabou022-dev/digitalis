"""Masquage des secrets dans les journaux (appliqué AVANT stockage, parsing et envoi IA).

Le masquage est « best effort » : il couvre les formats courants, pas tous les secrets possibles.
"""
from __future__ import annotations

import re

MASK = "[MASQUÉ]"

_PRIVATE_KEY = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S
)

# (motif, remplacement) — appliqués dans l'ordre
_PATTERNS: list[tuple[re.Pattern, str]] = [
    # Authorization: Bearer xxx / Basic xxx
    (re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}"), r"\1 " + MASK),
    # JWT (trois segments base64url)
    (re.compile(r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\b"), MASK),
    # clés AWS / GitHub / Slack / génériques sk-
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), MASK),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"), MASK),
    (re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"), MASK),
    (re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b"), MASK),
    # chaînes de connexion user:password@host
    (re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://[^/\s:@]+):([^@\s/]+)@"), r"\1:" + MASK + "@"),
    # clé=valeur / clé: valeur pour les noms sensibles
    (
        re.compile(
            r"(?i)\b(pass(?:word|wd)?|pwd|secret|token|api[_-]?key|access[_-]?key|"
            r"client[_-]?secret|auth(?:orization)?|session(?:id)?|cookie|set-cookie)"
            r"(\s*[=:]\s*)(\"[^\"]*\"|'[^']*'|[^\s,;&]+)"
        ),
        r"\1\2" + MASK,
    ),
    # paramètres d'URL sensibles
    (
        re.compile(r"(?i)([?&](?:token|key|apikey|api_key|password|pwd|secret|sig|signature)=)[^&\s]+"),
        r"\1" + MASK,
    ),
    # e-mails (données personnelles inutiles au diagnostic)
    (re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "[EMAIL]"),
]


def redact(text: str) -> str:
    """Retourne le texte avec les secrets connus masqués."""
    if not text:
        return text
    text = _PRIVATE_KEY.sub(MASK, text)
    for pattern, repl in _PATTERNS:
        text = pattern.sub(repl, text)
    return text


def neutralize_control_chars(text: str) -> str:
    """Limite l'injection de logs : retire retours chariot / caractères de contrôle."""
    return re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", text.replace("\r", "\\r"))
