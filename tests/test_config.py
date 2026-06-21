from pathlib import Path

import pytest

from vuln_agent.config import load_config


def test_load_default_config_when_file_missing(tmp_path: Path) -> None:
    config = load_config(project_root=tmp_path)

    assert config.source is None
    assert config.runs_dir == tmp_path / "runs"
    assert config.require_authorization_ack is True
    assert config.safety["discovery_mode"] == "broad"
    assert config.safety["candidate_assets_enabled"] is True
    assert config.safety["max_depth"] is None
    assert config.safety["max_requests_per_second"] == 2
    assert config.safety["default_ports"] == []
    assert config.nuclei["rate_limit"] == 2
    assert "exposure" in config.nuclei["tags"]


def test_load_config_merges_defaults(tmp_path: Path) -> None:
    config_path = tmp_path / "config.yaml"
    config_path.write_text("app:\n  runs_dir: custom-runs\n", encoding="utf-8")

    config = load_config(config_path, project_root=tmp_path)

    assert config.source == config_path
    assert config.runs_dir == tmp_path / "custom-runs"
    assert config.save_config_snapshot is True


def test_load_config_resolves_llm_values_from_dotenv(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for name in ("LLM_PROVIDER", "LLM_MODEL", "LLM_API_KEY", "LLM_BASE_URL"):
        monkeypatch.delenv(name, raising=False)

    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        "\n".join(
            [
                "llm:",
                "  provider: ${LLM_PROVIDER}",
                "  model: ${LLM_MODEL}",
                "  api_key: ${LLM_API_KEY}",
                "  base_url: ${LLM_BASE_URL}",
            ]
        ),
        encoding="utf-8",
    )
    (tmp_path / ".env").write_text(
        "\n".join(
            [
                "LLM_PROVIDER=openai-compatible",
                "LLM_MODEL=test-model",
                "LLM_API_KEY=sk-test",
                "LLM_BASE_URL=https://example.test/v1",
            ]
        ),
        encoding="utf-8",
    )

    config = load_config(config_path, project_root=tmp_path)

    assert config.llm["provider"] == "openai-compatible"
    assert config.llm["model"] == "test-model"
    assert config.llm["api_key"] == "sk-test"
    assert config.llm["base_url"] == "https://example.test/v1"


def test_load_config_fails_when_required_env_placeholder_is_missing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("MISSING_LLM_MODEL", raising=False)
    config_path = tmp_path / "config.yaml"
    config_path.write_text("llm:\n  model: ${MISSING_LLM_MODEL}\n", encoding="utf-8")

    with pytest.raises(ValueError, match="MISSING_LLM_MODEL"):
        load_config(config_path, project_root=tmp_path)


def test_sanitized_config_redacts_direct_secret_values(tmp_path: Path) -> None:
    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        "llm:\n  api_key: should-not-be-snapshotted\n",
        encoding="utf-8",
    )

    config = load_config(config_path, project_root=tmp_path)

    assert config.sanitized_data()["llm"]["api_key"] == "<redacted>"
