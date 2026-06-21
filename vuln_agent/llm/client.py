from __future__ import annotations

import os
import re
from dataclasses import dataclass
from typing import Any

from openai import OpenAI, OpenAIError

SECRET_PREFIXES = ("sk-", "sk_", "sess-", "key-")
ANSI_ESCAPE_PATTERN = re.compile(r"\x1b\[[0-9;]*m")
TRAILING_COLOR_FRAGMENT_PATTERN = re.compile(r"(?:\[[0-9;]*m\])+$")


class LLMConfigError(RuntimeError):
    """Raised when the LLM provider cannot be configured."""


@dataclass(frozen=True)
class LLMHealthResult:
    provider: str
    model: str
    status: str
    message: str


@dataclass(frozen=True)
class LLMTextResponse:
    output_text: str


class LLMResponsesAdapter:
    def __init__(self, client: OpenAI, llm_config: dict[str, Any]) -> None:
        self._client = client
        self._provider = str(llm_config.get("provider", "openai")).lower()
        self._base_url = str(llm_config.get("base_url", ""))
        self._temperature = float(llm_config.get("temperature", 0.1))

    def create(
        self,
        *,
        model: str,
        input: Any,
        max_output_tokens: int,
        **kwargs: Any,
    ) -> Any:
        normalized_model = normalize_model_name(model)
        if self._uses_responses_api():
            return self._client.responses.create(
                model=normalized_model,
                input=input,
                max_output_tokens=max_output_tokens,
                **kwargs,
            )
        completion = self._client.chat.completions.create(
            model=normalized_model,
            messages=normalize_messages(input),
            max_tokens=max_output_tokens,
            temperature=self._temperature,
        )
        message = completion.choices[0].message if completion.choices else None
        return LLMTextResponse(output_text=str(getattr(message, "content", "") or ""))

    def _uses_responses_api(self) -> bool:
        if self._provider == "openai" and "api.openai.com" in self._base_url:
            return True
        return self._provider == "openai" and not self._base_url


class LLMClientAdapter:
    def __init__(self, client: OpenAI, llm_config: dict[str, Any]) -> None:
        self.raw_client = client
        self.responses = LLMResponsesAdapter(client, llm_config)


def create_llm_client(llm_config: dict[str, Any]) -> LLMClientAdapter:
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

    return LLMClientAdapter(OpenAI(**client_kwargs), llm_config)


def normalize_messages(input_value: Any) -> list[dict[str, str]]:
    if isinstance(input_value, str):
        return [{"role": "user", "content": input_value}]
    if isinstance(input_value, list):
        messages = []
        for item in input_value:
            if not isinstance(item, dict):
                continue
            role = str(item.get("role") or "user")
            content = item.get("content")
            if isinstance(content, str):
                messages.append({"role": role, "content": content})
            else:
                messages.append({"role": role, "content": str(content)})
        if messages:
            return messages
    return [{"role": "user", "content": str(input_value)}]


def normalize_model_name(value: str) -> str:
    model = ANSI_ESCAPE_PATTERN.sub("", value.strip())
    return TRAILING_COLOR_FRAGMENT_PATTERN.sub("", model).strip()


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
    model = normalize_model_name(str(llm_config.get("model", "gpt-5.5")))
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
