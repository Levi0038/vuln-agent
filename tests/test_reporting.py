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
from vuln_agent.memory.store import dump_json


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


def test_report_data_extracts_llm_reflection_insights(tmp_path: Path) -> None:
    server, _, record, store, metadata = create_run_with_findings(tmp_path)
    try:
        store.insert_observation(
            run_id=record.run_id,
            source_tool="agent_reasoning",
            observation_type="llm_reflection",
            value={
                "reflection": {
                    "next_strategy": "优先复核 wp-config.php_Old 的 403 是否稳定；再验证 upload.php3 是否只暴露路径而非真实上传接口。",
                    "hypotheses": [
                        {"hypothesis": "缓存投毒 finding 未被 payload probe 复现，可能是误报或仅 header 级别回显。"}
                    ],
                    "false_positive_adjustments": ["后续降低未复现 header 反射 finding 的优先级。"],
                }
            },
            confidence=0.9,
        )
        report = build_report_data(store, record.run_id, metadata)
    finally:
        server.shutdown()

    insights = report["agent_insights"]
    assert insights["source"] == "llm_reflection"
    assert any("wp-config.php_Old" in item for item in insights["next_steps"])
    assert any("缓存投毒" in item for item in insights["hypotheses"])


def test_report_data_ignores_invalid_llm_reflection_fallback(tmp_path: Path) -> None:
    server, _, record, store, metadata = create_run_with_findings(tmp_path)
    try:
        store.insert_observation(
            run_id=record.run_id,
            source_tool="agent_reasoning",
            observation_type="llm_reflection",
            value={
                "reflection": {
                    "hypotheses": [],
                    "next_strategy": "LLM reflection output was not valid JSON; continue with stored findings and conservative validation.",
                    "false_positive_adjustments": [],
                    "raw_output_preview": "not json",
                }
            },
            confidence=0.9,
        )
        report = build_report_data(store, record.run_id, metadata)
    finally:
        server.shutdown()

    assert report["agent_insights"]["source"] == "rules"
    assert report["agent_insights"]["next_steps"] == []


def test_report_filters_stale_scope_failures_and_separates_running_tools(tmp_path: Path) -> None:
    server, _, record, store, metadata = create_run_with_findings(tmp_path)
    try:
        stale_id = store.insert_tool_run(
            run_id=record.run_id,
            tool_name="llm_payload_probe",
            input_json={"url": "https://crm.example.com/register"},
            status="skipped",
            parsed_json={"message": "Active target is not in scope: https://crm.example.com/register"},
            error_type="out_of_scope",
        )
        store.insert_observation(
            run_id=record.run_id,
            source_tool="agent_scope",
            observation_type="scope_promotion",
            value={"promoted_hosts": ["crm.example.com"], "stale_tool_run_ids": [stale_id]},
            confidence=1.0,
        )
        store.start_tool_run(
            run_id=record.run_id,
            tool_name="ctf_dirsearch",
            input_json={"url": "https://crm.example.com"},
        )
        store.insert_tool_run(
            run_id=record.run_id,
            tool_name="safe_scan",
            input_json={"url": "https://crm.example.com"},
            status="error",
            parsed_json={"message": "[Errno 11001] getaddrinfo failed"},
            error_type="network_error",
        )

        report = build_report_data(store, record.run_id, metadata)
    finally:
        server.shutdown()

    failures = report["failures_and_limitations"]
    failed_tool_names = [item["tool_name"] for item in failures["failed_tools"]]
    assert "llm_payload_probe" not in failed_tool_names
    assert "safe_scan" in failed_tool_names
    assert failures["running_tools"][0]["tool_name"] == "ctf_dirsearch"
    assert any("历史限制" in item for item in failures["limitations"])


def test_report_filters_scope_failure_when_host_is_now_allowed(tmp_path: Path) -> None:
    server, _, record, store, metadata = create_run_with_findings(tmp_path)
    try:
        scope = dict(metadata["scope"])
        scope["allowed_domains"] = [*scope.get("allowed_domains", []), "crm.example.com"]
        with store.connect() as connection:
            connection.execute(
                "UPDATE targets SET scope_json = ? WHERE run_id = ?",
                (dump_json(scope), record.run_id),
            )
            connection.commit()
        store.insert_tool_run(
            run_id=record.run_id,
            tool_name="safe_scan",
            input_json={"url": "https://crm.example.com"},
            status="skipped",
            parsed_json={"message": "Active target is not in scope: https://crm.example.com"},
            error_type="out_of_scope",
        )

        report = build_report_data(store, record.run_id, metadata)
    finally:
        server.shutdown()

    failed_tool_names = [item["tool_name"] for item in report["failures_and_limitations"]["failed_tools"]]
    assert "safe_scan" not in failed_tool_names
    assert any("历史限制" in item for item in report["failures_and_limitations"]["limitations"])
