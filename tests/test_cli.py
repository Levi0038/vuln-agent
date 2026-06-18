from pathlib import Path

from typer.testing import CliRunner

from vuln_agent.cli import app
from vuln_agent.config import load_config
from vuln_agent.memory import MemoryStore
from vuln_agent.runs import create_run
from vuln_agent.safety import build_scope


def test_asset_scope_command_updates_candidate_asset(tmp_path: Path) -> None:
    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        f"app:\n  runs_dir: {tmp_path / 'runs'}\n",
        encoding="utf-8",
    )
    config = load_config(config_path, project_root=tmp_path)
    scope = build_scope("https://example.com", config.safety)
    record = create_run("https://example.com", config, scope=scope.to_dict())
    store = MemoryStore(record.db_path)
    asset_id = store.insert_asset(
        run_id=record.run_id,
        host="candidate.example.net",
        source="subdomain_enum",
        scope_status="candidate",
    )

    runner = CliRunner()
    result = runner.invoke(
        app,
        [
            "asset-scope",
            record.run_id,
            str(asset_id),
            "in_scope",
            "--config",
            str(config_path),
        ],
    )

    assert result.exit_code == 0
    row = store.fetch_one("SELECT scope_status FROM assets WHERE id = ?", (asset_id,))
    assert row == {"scope_status": "in_scope"}
