"""LLM provider interface shared by the agent planner and the server's answer generator.

Providers are deliberately tiny: one async `generate()` call that returns text, with an
optional JSON schema for structured output. Anything that goes wrong (connection refused,
egress blocked, timeout, bad status, empty output) surfaces as `LLMUnavailable`, so every
caller has exactly one failure to handle and a deterministic fallback to take.

* `FakeLLM`    scripted responses for tests (no network, records every prompt).
* `OllamaProvider` a local model server inside the boundary (http://ollama:11434 in compose).
"""

from __future__ import annotations

from .providers import FakeLLM, LLMProvider, LLMUnavailable, OllamaProvider, provider_from_env

__all__ = ["FakeLLM", "LLMProvider", "LLMUnavailable", "OllamaProvider", "provider_from_env"]
