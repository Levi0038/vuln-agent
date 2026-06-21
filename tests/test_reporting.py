import json
from pathlib import Path

from typer.testing import CliRunner

from helpers import start_server
from vuln_agent.cli import app
from vuln_agent.config import load_config
from vuln_agent.memory import MemoryStore
from vuln_agent.reporting import build_report_data, render_markdown_report
from vuln_agent.runs import create_run, load_run
from vuln_agent.safety import RiskPolicy, build_scope
from vuln_agent.tools import ToolCallContext, ToolExecutor, default_registry


def create_run_with_findings(tmp_path: Path):
    server, target_url = start_server()
    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        f"app:\n  runs_dir: {tmp_path / 'runs'}\n",
        encoding="utf-8",
    )
    config = load_config(config_path, project_root=tmp_path)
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
    store.insert_endpoint(record.run_id, f"{target_url}/static/app.js", "test")
    executor.execute(
        "safe_scan",
        {
            "url": target_url,
            "endpoint_urls": [f"{target_url}/static/app.js"],
        },
        context,
    )
    metadata = load_run(record.run_id, config)
    return server, config_path, record, store, metadata


def test_build_report_data_and_markdown_include_required_sections(tmp_path: Path) -> None:
    server, _, record, store, metadata = create_run_with_findings(tmp_path)
    try:
        report = build_report_data(store, record.run_id, metadata)
        markdown = render_markdown_report(report)
    finally:
        server.shutdown()

    assert report["run"]["id"] == record.run_id
    assert report["findings"]["total"] >= 5
    assert report["tool_runs"]["total"] >= 1
    assert report["failures_and_limitations"]["limitations"]
    assert "## 扫描范围" in markdown
    assert "## 漏洞发现" in markdown
    assert "#### 证据" in markdown
    assert "#### 复现步骤" in markdown
    assert "#### 修复建议" in markdown
    assert "## 工具运行记录" in markdown
    assert "## 失败与限制" in markdown


def test_report_cli_regenerates_markdown_and_json_files(tmp_path: Path) -> None:
    server, config_path, record, _, _ = create_run_with_findings(tmp_path)
    try:
        result = CliRunner().invoke(
            app,
            ["report", record.run_id, "--config", str(config_path)],
        )
    finally:
        server.shutdown()

    report_path = record.run_dir / "report.md"
    json_path = record.run_dir / "report.json"
    report_json = json.loads(json_path.read_text(encoding="utf-8"))
    report_markdown = report_path.read_text(encoding="utf-8")

    assert result.exit_code == 0
    assert "Report Generated" in result.output
    assert report_path.is_file()
    assert json_path.is_file()
    assert report_json["run"]["id"] == record.run_id
    assert report_json["findings"]["total"] >= 5
    assert "Exposed .env file" in report_markdown


def test_report_explains_auth_context_needed_for_second_stage(tmp_path: Path) -> None:
    server, _, record, store, metadata = create_run_with_findings(tmp_path)
    try:
        store.insert_endpoint(record.run_id, f"{metadata['target']}/#/studentLogin/test", "playwright_crawl")
        store.insert_observation(
            run_id=record.run_id,
            source_tool="workflow",
            observation_type="second_stage_plan",
            value={
                "interesting_endpoints": [f"{metadata['target']}/api/student/profile"],
                "needs_auth_context": True,
            },
            confidence=0.9,
        )
        report = build_report_data(store, record.run_id, metadata)
    finally:
        server.shutdown()

    limitations = "\n".join(report["failures_and_limitations"]["limitations"])
    assert "认证流量" in limitations
    assert "Burp/HAR" in limitations
