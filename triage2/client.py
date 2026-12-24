"""Minimal client for any OpenAI-compatible chat endpoint (OpenAI, OpenRouter, Ollama, vLLM, LM Studio...)."""
from __future__ import annotations
import json, os, time, urllib.error, urllib.request


class Chat:
    def __init__(self, model: str, base_url: str, key_env: str = "OPENAI_API_KEY", extra: dict | None = None, timeout: int = 600, tries: int = 5) -> None:
        self.model, self.url, self.extra, self.timeout, self.tries = model, base_url.rstrip("/") + "/chat/completions", extra or {}, timeout, tries
        self.key = os.environ.get(key_env, "")
        self.usage = {"prompt_tokens": 0, "completion_tokens": 0}

    def __call__(self, messages: list[dict]) -> str:
        body = json.dumps({"model": self.model, "messages": messages, **self.extra}).encode()
        head = {"Content-Type": "application/json", **({"Authorization": f"Bearer {self.key}"} if self.key else {})}
        for i in range(self.tries):
            try:
                with urllib.request.urlopen(urllib.request.Request(self.url, body, head), timeout=self.timeout) as r:
                    d = json.load(r)
                for k in self.usage:
                    self.usage[k] += (d.get("usage") or {}).get(k) or 0
                msg = d["choices"][0]["message"]
                text = msg.get("content") or ""
                if text.strip():
                    return text
                if (msg.get("reasoning") or msg.get("reasoning_content") or "").strip():
                    why = "empty content (reasoning exhausted max_tokens)"
                else:
                    why = "empty reply"
            except urllib.error.HTTPError as e:
                why = f"HTTP {e.code}: {e.read()[:300]!r}"
                if e.code in (400, 401, 403, 404):
                    raise RuntimeError(why) from None
            except (OSError, KeyError, IndexError, ValueError) as e:
                why = repr(e)
            if i + 1 < self.tries:
                time.sleep(min(60, 2 ** i * 2))
        raise RuntimeError(f"gave up after {self.tries} tries: {why}")
