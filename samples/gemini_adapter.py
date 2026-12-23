import json
import os
import urllib.error
import urllib.request

from app.services.ai_adapter import SYSTEM_PROMPT


class GeminiAdapter:
    """Appelle l'API Gemini de Google (cle dans GEMINI_API_KEY)."""
    name = "gemini"

    def __init__(self, api_key=None, model=None, timeout=30):
        self.api_key = (api_key or os.environ.get("GEMINI_API_KEY", "")).strip()
        self.model = model or os.environ.get("DIGITALIS_AI_MODEL", "gemini-2.5-flash")
        self.timeout = timeout

    def explain(self, payload: dict) -> str:
        if not self.api_key:
            raise RuntimeError("GEMINI_API_KEY manquante")
        body = json.dumps({
            "systemInstruction": {"parts": [{"text": SYSTEM_PROMPT}]},
            "contents": [{"role": "user", "parts": [{"text": json.dumps(payload, ensure_ascii=False)}]}],
            "generationConfig": {"maxOutputTokens": 1500},
        }).encode()
        req = urllib.request.Request(
            f"https://generativelanguage.googleapis.com/v1beta/models/{self.model}:generateContent",
            data=body, method="POST",
            headers={"x-goog-api-key": self.api_key, "content-type": "application/json"},
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                data = json.loads(resp.read())
        except urllib.error.HTTPError as e:
            detail = e.read().decode("utf-8", "replace")[:250]
            raise RuntimeError(f"Google a repondu {e.code} : {detail}")
        parts = data.get("candidates", [{}])[0].get("content", {}).get("parts", [])
        return "".join(p.get("text", "") for p in parts)
