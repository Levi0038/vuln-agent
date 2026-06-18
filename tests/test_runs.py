from pathlib import Path

from vuln_agent.config import load_config
from vuln_agent.memory import MemoryStore
from vuln_agent.runs import create_run, load_run
from vuln_agent.safety import RateLimit, RiskPolicy, build_scope


def test_create_run_writes_metadata_and_config_snapshot(tmp_path: Path) -> None:
    config = load_config(project_root=tmp_path)
    scope = build_scope("https://example.com", config.safety)
    risk_policy = RiskPolicy.from_config(config.safety)
    rate_limit = RateLimit.from_config(config.safety)

    record = create_run(
        "https://example.com",
        config,
        scope=scope.to_dict(),
        risk_policy=risk_policy.to_dict(),
        rate_limit=rate_limit.to_dict(),
    )

    assert record.status == "initialized"
    assert record.run_dir.exists()
    assert (record.run_dir / "artifacts").is_dir()
    assert (record.run_dir / "metadata.json").is_file()
    assert (record.run_dir / "config.snapshot.json").is_file()
    assert (record.run_dir / "run.db").is_file()

    metadata = load_run(record.run_id, config)
    assert metadata["target"] == "https://example.com"
    assert metadata["status"] == "initialized"
    assert metadata["db_path"].endswith("run.db")
    assert metadata["scope"]["allowed_domains"] == ["example.com"]
    assert metadata["scope"]["allowed_ports"] == []
    assert metadata["scope"]["mode"] == "broad"
    assert metadata["scope"]["candidate_assets_enabled"] is True
    assert metadata["scope"]["active_testing_requires_in_scope"] is True
    assert metadata["scope"]["port_policy"] == "any"
    assert metadata["risk_policy"]["allow_passive"] is True
    assert metadata["rate_limit"]["max_requests_per_second"] == 2.0


def test_create_run_writes_sanitized_config_snapshot(tmp_path: Path) -> None:
    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        "llm:\n  api_key: should-not-be-snapshotted\n",
        encoding="utf-8",
    )
    config = load_config(config_path, project_root=tmp_path)

    record = create_run("https://example.com", config)
    snapshot = (record.run_dir / "config.snapshot.json").read_text(encoding="utf-8")

    assert "should-not-be-snapshotted" not in snapshot
    assert "<redacted>" in snapshot


def test_load_run_reads_current_status_from_database(tmp_path: Path) -> None:
    config = load_config(project_root=tmp_path)
    scope = build_scope("https://example.com", config.safety)
    record = create_run("https://example.com", config, scope=scope.to_dict())
    store = MemoryStore(record.db_path)

    store.update_run_status(record.run_id, "interrupted")

    metadata = load_run(record.run_id, config)
    assert metadata["status"] == "interrupted"
    assert metadata["db_started_at"] == record.created_at
    assert metadata["db_finished_at"] is None
