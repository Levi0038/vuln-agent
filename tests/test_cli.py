from pathlib import Path

from typer.testing import CliRunner

from vuln_agent.cli import app, scope_from_metadata
from vuln_agent.config import load_config
from vuln_agent.memory import MemoryStore
from vuln_agent.runs import create_run, load_run
from vuln_agent.safety import build_scope, classify_discovered_url
from vuln_agent.safety.scope import AssetScopeStatus
from helpers import start_server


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
    promoted_config = load_config(config_path, project_root=tmp_path)
    promoted_scope = scope_from_metadata(load_run(record.run_id, promoted_config))
    assert classify_discovered_url("https://candidate.example.net", promoted_scope) == AssetScopeStatus.IN_SCOPE


def test_tools_command_lists_registered_tools() -> None:
    runner = CliRunner()

    result = runner.invoke(app, ["tools"])

    assert result.exit_code == 0
    assert "echo_discovery" in result.output
    assert "active_scope_check" in result.output
    assert "web_probe" in result.output
    assert "robots_probe" in result.output
    assert "site_crawl" in result.output
    assert "katana" in result.output
    assert "nuclei" in result.output
    assert "swagger_probe" in result.output
    assert "playwright_crawl" in result.output
    assert "safe_scan" in result.output


def test_tool_run_command_executes_and_records_result(tmp_path: Path) -> None:
    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        f"app:\n  runs_dir: {tmp_path / 'runs'}\n",
        encoding="utf-8",
    )
    config = load_config(config_path, project_root=tmp_path)
    scope = build_scope("https://example.com", config.safety)
    record = create_run("https://example.com", config, scope=scope.to_dict())
    store = MemoryStore(record.db_path)

    runner = CliRunner()
    result = runner.invoke(
        app,
        [
            "tool-run",
            record.run_id,
            "echo_discovery",
            '{"host":"api.example.com","scheme":"https"}',
            "--config",
            str(config_path),
        ],
    )

    assert result.exit_code == 0
    tool_run = store.fetch_one(
        "SELECT tool_name, status FROM tool_runs WHERE tool_name = ?",
        ("echo_discovery",),
    )
    asset = store.fetch_one(
        "SELECT host, scope_status FROM assets WHERE host = ?",
        ("api.example.com",),
    )
    assert tool_run == {"tool_name": "echo_discovery", "status": "ok"}
    assert asset == {"host": "api.example.com", "scope_status": "in_scope"}


def test_recon_command_runs_basic_tools_for_run(tmp_path: Path) -> None:
    server, target_url = start_server()
    try:
        config_path = tmp_path / "config.yaml"
        config_path.write_text(
            f"app:\n  runs_dir: {tmp_path / 'runs'}\n",
            encoding="utf-8",
        )
        config = load_config(config_path, project_root=tmp_path)
        scope = build_scope(target_url, config.safety)
        record = create_run(target_url, config, scope=scope.to_dict())
        store = MemoryStore(record.db_path)

        runner = CliRunner()
        result = runner.invoke(
            app,
            [
                "recon",
                record.run_id,
                "--config",
                str(config_path),
            ],
        )

        assert result.exit_code == 0
        assert "web_probe" in result.output
        tool_run_count = store.fetch_one(
            "SELECT COUNT(*) AS count FROM tool_runs WHERE run_id = ?",
            (record.run_id,),
        )
        assert tool_run_count["count"] == 4
    finally:
        server.shutdown()


def test_crawl_and_surface_commands_run_for_run(tmp_path: Path) -> None:
    server, target_url = start_server()
    try:
        config_path = tmp_path / "config.yaml"
        config_path.write_text(
            f"app:\n  runs_dir: {tmp_path / 'runs'}\n",
            encoding="utf-8",
        )
        config = load_config(config_path, project_root=tmp_path)
        scope = build_scope(target_url, config.safety)
        record = create_run(target_url, config, scope=scope.to_dict())
        store = MemoryStore(record.db_path)

        runner = CliRunner()
        crawl_result = runner.invoke(
            app,
            [
                "crawl",
                record.run_id,
                "--config",
                str(config_path),
            ],
        )
        surface_result = runner.invoke(
            app,
            [
                "surface",
                record.run_id,
                "--config",
                str(config_path),
            ],
        )

        assert crawl_result.exit_code == 0
        assert "site_crawl" in crawl_result.output
        assert surface_result.exit_code == 0
        assert "Attack Surface" in surface_result.output
        endpoint_count = store.fetch_one(
            "SELECT COUNT(*) AS count FROM endpoints WHERE run_id = ?",
            (record.run_id,),
        )
        surface_observation = store.fetch_one(
            "SELECT type FROM observations WHERE run_id = ? AND source_tool = ?",
            (record.run_id, "attack_surface"),
        )
        assert endpoint_count["count"] >= 4
        assert surface_observation == {"type": "attack_surface"}
    finally:
        server.shutdown()
