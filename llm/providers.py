from __future__ import annotations

import os
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from typing import Any, Protocol

import httpx


class LLMUnavailable(RuntimeError):
    """The model could not produce an answer; callers fall back to a deterministic path."""


class LLMProvider(Protocol):
    name: str

    async def generate(self, prompt: str, *, system: str | None = None, json_schema: dict[str, Any] | None = None) -> str: ...


@dataclass
class FakeLLM:
    """Returns scripted responses in order. A response may be an exception to raise, or a callable(prompt) -> str."""

    responses: Sequence[str | Exception | Callable[[str], str]]
    name: str = "fake"
    prompts: list[str] = field(default_factory=list)
    schemas: list[dict[str, Any] | None] = field(default_factory=list)

    async def generate(self, prompt: str, *, system: str | None = None, json_schema: dict[str, Any] | None = None) -> str:
        self.prompts.append(prompt)
        self.schemas.append(json_schema)
        index = len(self.prompts) - 1
        if index >= len(self.responses):
            raise LLMUnavailable("fake LLM has no scripted response left")
        item = self.responses[index]
        if isinstance(item, Exception):
            raise item
        return item(prompt) if callable(item) else item


class OllamaProvider:
    """Calls a local Ollama server's /api/chat. Temperature 0, optional JSON-schema structured output."""

    def __init__(self, base_url: str, model: str, *, timeout: float = 60.0, transport: httpx.AsyncBaseTransport | None = None):
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.name = f"ollama:{model}"
        self._timeout = timeout
        self._transport = transport  # injectable for tests

    async def generate(self, prompt: str, *, system: str | None = None, json_schema: dict[str, Any] | None = None) -> str:
        messages = ([{"role": "system", "content": system}] if system else []) + [{"role": "user", "content": prompt}]
        payload: dict[str, Any] = {"model": self.model, "messages": messages, "stream": False, "options": {"temperature": 0}}
        if json_schema is not None:
            payload["format"] = json_schema
        try:
            async with httpx.AsyncClient(timeout=self._timeout, transport=self._transport) as client:
                resp = await client.post(f"{self.base_url}/api/chat", json=payload)
                resp.raise_for_status()
                text = (resp.json().get("message") or {}).get("content", "")
        except (httpx.HTTPError, OSError, ValueError) as exc:  # EgressBlocked is an OSError
            raise LLMUnavailable(f"{self.name} unavailable: {type(exc).__name__}: {exc}") from exc
        if not text.strip():
            raise LLMUnavailable(f"{self.name} returned an empty response")
        return text


def provider_from_env(prefix: str = "OLLAMA") -> OllamaProvider | None:
    url = os.getenv(f"{prefix}_URL")
    if not url:
        return None
    return OllamaProvider(url, os.getenv(f"{prefix}_MODEL", "llama3.2"), timeout=float(os.getenv(f"{prefix}_TIMEOUT", "60")))
