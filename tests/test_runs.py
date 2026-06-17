from pathlib import Path

from vuln_agent.config import load_config
from vuln_agent.runs import create_run, load_run


def test_create_run_writes_metadata_and_config_snapshot(tmp_path: Path) -> None:
    config = load_config(project_root=tmp_path)

    record = create_run("https://example.com", config)

    assert record.status == "initialized"
    assert record.run_dir.exists()
    assert (record.run_dir / "artifacts").is_dir()
    assert (record.run_dir / "metadata.json").is_file()
    assert (record.run_dir / "config.snapshot.json").is_file()

    metadata = load_run(record.run_id, config)
    assert metadata["target"] == "https://example.com"
    assert metadata["status"] == "initialized"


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
