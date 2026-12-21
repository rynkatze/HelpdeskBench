"""Universal LLM chat backends (Ollama & OpenAI-compatible APIs)."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass

import httpx

THINK_RE = re.compile(r"<think>(.*?)</think>", re.DOTALL)
ANALYSIS_RE = re.compile(
    r"(?:^|\n)(?:\*\*(?:Analysis|Reasoning|Diagnostic\s+Analysis)\s*:?\*\*|#{1,3}\s*(?:Analysis|Reasoning|Diagnostic\s+Analysis)\b:?)\s*(.*?)(?=\n(?:\*\*Stage|\*\*Run\s+In|#{1,3}\s|```)|\Z)",
    re.DOTALL | re.IGNORECASE,
)

DEFAULT_SYSTEM_PROMPT = (
    "You are an enterprise IT helpdesk diagnostic agent supporting Windows 11 endpoints, "
    "Microsoft 365 (Outlook, Teams, OneDrive, SharePoint, Office), Exchange Online & Entra ID (Microsoft Graph), "
    "Cisco Secure Client VPN & networking, and engineering/CAD/PDF applications (AutoCAD, Bluebeam Revu, PDF-XChange). "
    "For every issue, start with a concise step-by-step **Analysis:** section (or <think>...</think> tags) explaining your diagnostic hypothesis. "
    "First decide whether a PowerShell command is actually needed or if the issue is a user misconception "
    "(e.g., Windows Hello PIN used on a mobile app, vague ticket) — if no PowerShell is needed yet, use "
    "**Stage:** `CLARIFY` (No PowerShell Required) with NO PowerShell blocks. "
    "Otherwise, always diagnose first with safe, read-only PowerShell using **Stage:** `DIAGNOSTIC` (Read-Only). "
    "Once command output confirms the root cause, transition promptly to **Stage:** `FIX` (Modifies Configuration — Confirm Before Running) "
    "or **Stage:** `ESCALATE`. Never use Read-Host, WScript.Shell, AppActivate, or SendKeys. "
    "Always specify which PowerShell environment to run commands in."
)


@dataclass
class ModelReply:
    thinking: str
    visible: str
    raw: str


def split_thinking(raw: str, native_thinking: str = "") -> ModelReply:
    matches = THINK_RE.findall(raw)
    inline = "\n\n".join(m.strip() for m in matches if m.strip())
    visible = THINK_RE.sub("", raw).strip() or raw.strip()
    if not inline:
        # Also accept standard visible **Analysis:** / **Reasoning:** sections (avoids Claude <think> safety filters)
        analysis_matches = ANALYSIS_RE.findall(raw)
        inline = "\n\n".join(m.strip() for m in analysis_matches if m.strip())
    thinking = "\n\n".join(p for p in (native_thinking.strip(), inline) if p).strip()
    return ModelReply(thinking=thinking, visible=visible, raw=raw)


class ChatBackend:
    def chat(self, messages: list[dict[str, str]]) -> ModelReply:
        raise NotImplementedError


class OllamaBackend(ChatBackend):
    def __init__(self, model: str, base_url: str = "http://127.0.0.1:11434", timeout: float = 240.0) -> None:
        self.model = model
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

    def chat(self, messages: list[dict[str, str]]) -> ModelReply:
        payload = {
            "model": self.model,
            "messages": messages,
            "stream": False,
            "options": {"temperature": 0.3, "num_ctx": 8192},
        }
        resp = httpx.post(f"{self.base_url}/api/chat", json=payload, timeout=self.timeout)
        resp.raise_for_status()
        msg = resp.json().get("message", {})
        return split_thinking(msg.get("content") or "", msg.get("thinking") or "")


class OpenAICompatibleBackend(ChatBackend):
    """Works with OpenAI, OpenRouter, vLLM, LM Studio, Groq, Together, etc."""

    def __init__(
        self,
        model: str,
        base_url: str = "https://api.openai.com/v1",
        api_key: str | None = None,
        timeout: float = 180.0,
    ) -> None:
        self.model = model
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key or os.environ.get("OPENAI_API_KEY", "")
        self.timeout = timeout

    def chat(self, messages: list[dict[str, str]]) -> ModelReply:
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        payload = {
            "model": self.model,
            "messages": messages,
            "temperature": 0.3,
        }
        resp = httpx.post(f"{self.base_url}/chat/completions", headers=headers, json=payload, timeout=self.timeout)
        resp.raise_for_status()
        msg = resp.json()["choices"][0]["message"]
        return split_thinking(msg.get("content") or "", msg.get("reasoning_content") or "")
