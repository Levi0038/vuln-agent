from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Any

from openai import OpenAI, OpenAIError

SECRET_PREFIXES = ("sk-", "sk_", "sess-", "key-")


class LLMConfigError(RuntimeError):
    """Raised when the LLM provider cannot be configured."""


@dataclass(frozen=True)
class LLMHealthResult:
    provider: str
    model: str
    status: str
    message: str


def create_llm_client(llm_config: dict[str, Any]) -> OpenAI:
    api_key = str(llm_config.get("api_key", "") or os.getenv("OPENAI_API_KEY", ""))
    if not api_key:
        raise LLMConfigError("Missing llm.api_key. Set LLM_API_KEY in .env.")

    client_kwargs: dict[str, Any] = {
        "api_key": api_key,
        "timeout": float(llm_config.get("timeout_seconds", 60)),
        "max_retries": int(llm_config.get("max_retries", 2)),
    }
    base_url = llm_config.get("base_url")
    if base_url:
        client_kwargs["base_url"] = str(base_url)

    return OpenAI(**client_kwargs)


def looks_like_secret(value: str) -> bool:
    normalized = value.strip().lower()
    return normalized.startswith(SECRET_PREFIXES) or len(value) >= 32 and "-" in value


def redact_secret_like_value(value: str) -> str:
    if looks_like_secret(value):
        return "<redacted-secret-like-value>"
    return value


def api_key_display_value(value: str | None) -> str:
    if value:
        return "<set>"
    return "<missing>"


def check_llm_connection(llm_config: dict[str, Any]) -> LLMHealthResult:
    provider = str(llm_config.get("provider", "openai"))
    model = str(llm_config.get("model", "gpt-5.5"))
    client = create_llm_client(llm_config)

    try:
        response = client.responses.create(
            model=model,
            input="Reply with exactly: ok",
            max_output_tokens=16,
        )
    except OpenAIError as exc:
        return LLMHealthResult(
            provider=provider,
            model=model,
            status="error",
            message=str(exc),
        )

    output_text = getattr(response, "output_text", "").strip()
    return LLMHealthResult(
        provider=provider,
        model=model,
        status="ok",
        message=output_text or "connected",
    )
