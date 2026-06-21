from __future__ import annotations

import pytest

from vuln_agent.llm.client import (
    LLMConfigError,
    api_key_display_value,
    create_llm_client,
    normalize_messages,
    normalize_model_name,
    redact_secret_like_value,
)


def test_create_llm_client_requires_api_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)

    with pytest.raises(LLMConfigError, match="LLM_API_KEY"):
        create_llm_client({"api_key": ""})


def test_create_llm_client_uses_configured_api_key() -> None:
    client = create_llm_client(
        {
            "api_key": "sk-test",
            "base_url": "https://api.openai.com/v1",
            "timeout_seconds": 3,
            "max_retries": 0,
        }
    )

    assert client is not None
    assert hasattr(client, "responses")


def test_normalize_model_name_removes_terminal_color_fragment() -> None:
    assert normalize_model_name("deepseek-v4-pro[1m]") == "deepseek-v4-pro"
    assert normalize_model_name("\x1b[1mdeepseek-chat\x1b[0m") == "deepseek-chat"


def test_normalize_messages_supports_responses_style_input() -> None:
    messages = normalize_messages(
        [
            {"role": "system", "content": "system prompt"},
            {"role": "user", "content": "hello"},
        ]
    )

    assert messages == [
        {"role": "system", "content": "system prompt"},
        {"role": "user", "content": "hello"},
    ]


def test_secret_like_values_are_redacted_for_display() -> None:
    assert redact_secret_like_value("sk-this-is-not-an-env-var") == "<redacted-secret-like-value>"
    assert redact_secret_like_value("OPENAI_API_KEY") == "OPENAI_API_KEY"


def test_api_key_display_value_never_returns_secret() -> None:
    assert api_key_display_value("sk-test") == "<set>"
    assert api_key_display_value("") == "<missing>"
