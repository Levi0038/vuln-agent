from __future__ import annotations

import pytest

from vuln_agent.llm.client import (
    LLMConfigError,
    api_key_display_value,
    create_llm_client,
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


def test_secret_like_values_are_redacted_for_display() -> None:
    assert redact_secret_like_value("sk-this-is-not-an-env-var") == "<redacted-secret-like-value>"
    assert redact_secret_like_value("OPENAI_API_KEY") == "OPENAI_API_KEY"


def test_api_key_display_value_never_returns_secret() -> None:
    assert api_key_display_value("sk-test") == "<set>"
    assert api_key_display_value("") == "<missing>"
