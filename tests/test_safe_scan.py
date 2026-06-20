from pathlib import Path

from typer.testing import CliRunner

from helpers import start_server
from vuln_agent.analysis.rules import default_rules_dir, load_rules
from vuln_agent.cli import app
from vuln_agent.config import load_config
from vuln_agent.memory import MemoryStore
from vuln_agent.runs import create_run
from vuln_agent.safety import RiskPolicy, build_scope
from vuln_agent.tools import ToolCallContext, ToolExecutor, ToolStatus, default_registry


def make_context(tmp_path: Path, target_url: str):
    config = load_config(project_root=tmp_path)
    scope = build_scope(target_url, config.safety)
    record = create_run(target_url, config, scope=scope.to_dict())
    store = MemoryStore(record.db_path)
    context = ToolCallContext(
        run_id=record.run_id,
        run_dir=record.run_dir,
        scope=scope,
        approved=True,
    )
    executor = ToolExecutor(
        default_registry(),
        store,
        RiskPolicy(allow_passive=True, allow_active=True, allow_intrusive=False),
    )
    return record, store, context, executor


def test_loads_default_yaml_rules() -> None:
    rules = load_rules(default_rules_dir())

    rule_ids = {rule.id for rule in rules}
    assert "exposed-env" in rule_ids
    assert "exposed-git-head" in rule_ids
    assert "exposed-swagger-json" in rule_ids


def test_safe_scan_generates_findings_from_rules_and_builtin_checks(tmp_path: Path) -> None:
    server, target_url = start_server()
    try:
        record, store, context, executor = make_context(tmp_path, target_url)
        store.insert_endpoint(record.run_id, f"{target_url}/static/app.js", "test")
        store.insert_endpoint(record.run_id, f"{target_url}/redirect?url=https://example.com", "test")

        execution = executor.execute(
            "safe_scan",
            {
                "url": target_url,
                "endpoint_urls": [
                    f"{target_url}/static/app.js",
                    f"{target_url}/redirect?url=https://example.com",
                ],
            },
            context,
        )

        findings = fetch_all(
            store,
            "SELECT title, severity, confidence, status, url FROM findings WHERE run_id = ?",
            (record.run_id,),
        )
        titles = {row["title"] for row in findings}
        assert execution.result.status == ToolStatus.OK
        assert "Exposed .env file" in titles
        assert "Exposed Git metadata" in titles
        assert "Directory listing enabled" in titles
        assert "Exposed Swagger/OpenAPI document" in titles
        assert "Potential sensitive information in JavaScript" in titles
        assert "Potential open redirect" in titles
        assert any(row["status"] == "confirmed" for row in findings)
    finally:
        server.shutdown()


def test_safe_scan_cli_requires_approval(tmp_path: Path) -> None:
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

        result = CliRunner().invoke(
            app,
            ["safe-scan", record.run_id, "--config", str(config_path)],
        )

        assert result.exit_code == 2
        assert "requires --approved" in result.output
    finally:
        server.shutdown()


def test_safe_scan_cli_runs_and_persists_findings(tmp_path: Path) -> None:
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
        store.insert_endpoint(record.run_id, f"{target_url}/static/app.js", "test")

        result = CliRunner().invoke(
            app,
            ["safe-scan", record.run_id, "--approved", "--config", str(config_path)],
        )

        finding_count = store.fetch_one(
            "SELECT COUNT(*) AS count FROM findings WHERE run_id = ?",
            (record.run_id,),
        )
        assert result.exit_code == 0
        assert "Safe Scan Results" in result.output
        assert finding_count["count"] >= 5
    finally:
        server.shutdown()


def fetch_all(store: MemoryStore, query: str, params: tuple[object, ...]) -> list[dict[str, object]]:
    with store.connect() as connection:
        return [dict(row) for row in connection.execute(query, params).fetchall()]
