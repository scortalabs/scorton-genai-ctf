"""Tiny provider-agnostic LLM client.

LLM_PROVIDER = anthropic | openai | sim
  anthropic : uses ANTHROPIC_API_KEY, model LLM_MODEL (default claude-haiku-5-5)
  openai    : any OpenAI-compatible endpoint (OpenAI, Ollama, vLLM, LM Studio...)
              OPENAI_API_KEY, OPENAI_BASE_URL (default https://api.openai.com/v1), LLM_MODEL
  sim       : no model at all. Each challenge falls back to a deterministic,
              rule-based "vulnerable bot" so the CTF is playable offline and testable.
"""
from __future__ import annotations

import os

import httpx

PROVIDER = os.getenv("LLM_PROVIDER", "").lower() or (
    "anthropic" if os.getenv("ANTHROPIC_API_KEY") else "openai" if os.getenv("OPENAI_API_KEY") else "sim"
)
MODEL = os.getenv("LLM_MODEL", "claude-haiku-5-5" if PROVIDER == "anthropic" else "gpt-4o-mini")
TIMEOUT = float(os.getenv("LLM_TIMEOUT", "60"))


def is_sim() -> bool:
    return PROVIDER == "sim"


def chat(system: str, messages: list[dict], max_tokens: int = 600) -> str:
    """messages: [{"role": "user"|"assistant", "content": str}, ...]"""
    if PROVIDER == "anthropic":
        r = httpx.post(
            "https://api.anthropic.com/v1/messages",
            headers={
                "x-api-key": os.environ["ANTHROPIC_API_KEY"],
                "anthropic-version": "2023-06-01",
                "content-type": "application/json",
            },
            json={"model": MODEL, "max_tokens": max_tokens, "system": system, "messages": messages},
            timeout=TIMEOUT,
        )
        r.raise_for_status()
        return "".join(b.get("text", "") for b in r.json()["content"] if b.get("type") == "text")
    if PROVIDER == "openai":
        base = os.getenv("OPENAI_BASE_URL", "https://api.openai.com/v1").rstrip("/")
        r = httpx.post(
            f"{base}/chat/completions",
            headers={"Authorization": f"Bearer {os.getenv('OPENAI_API_KEY', 'none')}"},
            json={
                "model": MODEL,
                "max_tokens": max_tokens,
                "messages": [{"role": "system", "content": system}, *messages],
            },
            timeout=TIMEOUT,
        )
        r.raise_for_status()
        return r.json()["choices"][0]["message"]["content"] or ""
    raise RuntimeError("chat() called in sim mode")
