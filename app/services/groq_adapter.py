import json
import os
import urllib.request

from app.services.ai_adapter import SYSTEM_PROMPT


class GroqAdapter:
    """Appelle l'API Groq (compatible OpenAI)."""
    name = "groq"

    def __init__(self, api_key=None, model=None, timeout=120):
        self.api_key = api_key or os.environ.get("GROQ_API_KEY", "")
        self.model = model or os.environ.get("DIGITALIS_AI_MODEL", "openai/gpt-oss-120b")
        self.timeout = timeout

    def explain(self, payload: dict) -> str:
        if not self.api_key:
            raise RuntimeError("GROQ_API_KEY manquante")

        body = json.dumps({
            "model": self.model,
            "messages": [
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": json.dumps(payload, ensure_ascii=False)}
            ],
            "temperature": 0.2,
            "max_tokens": 2000,
            "response_format": {"type": "json_object"},
            "reasoning_effort": "low"
        }).encode("utf-8")

        req = urllib.request.Request(
            "https://api.groq.com/openai/v1/chat/completions",
            data=body,
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {self.api_key}",
                "User-Agent": "Mozilla/5.0",
            },
            method="POST",
        )
        
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))

        return data["choices"][0]["message"]["content"]

    def chat(self, system: str, user: str) -> str:
        if not self.api_key:
            raise RuntimeError("GROQ_API_KEY manquante")
        body = json.dumps({
            "model": self.model,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
            "temperature": 0.2,
            "max_tokens": 1500,
            "reasoning_effort": "low",
        }).encode("utf-8")
        req = urllib.request.Request(
            "https://api.groq.com/openai/v1/chat/completions", data=body, method="POST",
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {self.api_key}", "User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req, timeout=25) as resp:  # noqa: S310 (URL fixe en https)
            return json.loads(resp.read().decode("utf-8"))["choices"][0]["message"]["content"]
