import json
import os
import urllib.request

from app.services.ai_adapter import SYSTEM_PROMPT


class GeminiAdapter:
    """Appelle l'API Gemini de Google (clé dans GEMINI_API_KEY)."""
    name = "gemini"

    def __init__(self, api_key=None, model=None, timeout=120):
        self.api_key = api_key or os.environ.get("GEMINI_API_KEY", "")
        self.model = model or os.environ.get("DIGITALIS_AI_MODEL", "gemini-3.5-flash-lite")
        self.timeout = timeout

    def explain(self, payload: dict) -> str:
        if not self.api_key:
            raise RuntimeError("GEMINI_API_KEY manquante")

        body = json.dumps({
            "systemInstruction": {
                "parts": [{
                    "text": SYSTEM_PROMPT + " Réponds UNIQUEMENT par un objet JSON valide, sans texte avant ni après, sans balises Markdown."
                }]
            },
            "contents": [{
                "role": "user",
                "parts": [{"text": json.dumps(payload, ensure_ascii=False)}]
            }],
            "generationConfig": {
                "maxOutputTokens": 1500,
                "responseMimeType": "application/json"
            }
        }).encode("utf-8")

        req = urllib.request.Request(
            f"https://generativelanguage.googleapis.com/v1beta/models/{self.model}:generateContent",
            data=body,
            headers={
                "Content-Type": "application/json",
                "x-goog-api-key": self.api_key
            },
            method="POST"
        )
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))

        candidates = data.get("candidates", [])
        if not candidates:
            raise RuntimeError("Gemini n'a retourné aucune réponse")

        parts = candidates[0].get("content", {}).get("parts", [])
        text_parts = [part.get("text", "") for part in parts if isinstance(part, dict)]
        raw = "".join(text_parts).strip()
        if not raw:
            raise RuntimeError("Gemini a retourné une réponse vide")

        return raw
