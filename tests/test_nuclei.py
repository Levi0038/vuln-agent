import json
import subprocess
from pathlib import Path

from typer.testing import CliRunner

from vuln_agent.analysis.nuclei_parser import parse_nuclei_jsonl
from vuln_agent.cli import app
from vuln_agent.config import load_config
from vuln_agent.memory import MemoryStore
from vuln_agent.runs import create_run
from vuln_agent.safety import RiskPolicy, build_scope
from vuln_agent.tools import ToolCallContext, ToolErrorType, ToolExecutor, ToolStatus, default_registry
from vuln_agent.tools import nuclei


def make_context(tmp_path: Path, target_url: str = "https://example.com"):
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


def sample_nuclei_jsonl() -> str:
    return json.dumps(
        {
            "template-id": "exposed-env",
            "template": "exposures/files/.env.yaml",
            "info": {
                "name": "Exposed Environment File",
                "severity": "high",
                "tags": ["exposure"],
            },
            "type": "http",
            "host": "https://example.com",
            "matched-at": "https://example.com/.env",
            "matcher-name": "word",
            "extracted-results": ["DB_PASSWORD"],
        }
    )


def test_parse_nuclei_jsonl_to_unified_findings() -> None:
    parsed = parse_nuclei_jsonl(sample_nuclei_jsonl() + "\n{bad json}\n")

    assert parsed["findings"][0]["title"] == "Exposed Environment File"
    assert parsed["findings"][0]["severity"] == "high"
    assert parsed["findings"][0]["url"] == "https://example.com/.env"
    assert parsed["observations"][-1]["type"] == "nuclei_parse_warning"


def test_nuclei_tool_parses_output_and_persists_findings_and_artifact(
    tmp_path: Path,
    monkeypatch,
) -> None:
    record, store, context, executor = make_context(tmp_path)
    endpoint_id = store.insert_endpoint(
        record.run_id,
        "https://example.com/.env",
        "test",
    )
    monkeypatch.setattr(nuclei, "find_nuclei", lambda: "nuclei")
    monkeypatch.setattr(
        nuclei,
        "run_command",
        lambda command, timeout: subprocess.CompletedProcess(command, 0, sample_nuclei_jsonl(), ""),
    )

    execution = executor.execute(
        "nuclei",
        {
            "url": "https://example.com",
            "endpoint_urls": ["https://example.com/.env"],
            "tags": ["exposure"],
            "severity": ["high"],
        },
        context,
    )

    finding = store.fetch_one(
        """
        SELECT title, severity, confidence, status, url, endpoint_id, tool_run_id
        FROM findings
        WHERE run_id = ?
        """,
        (record.run_id,),
    )
    artifact = store.fetch_one(
        "SELECT type, path FROM artifacts WHERE run_id = ? AND tool_run_id = ?",
        (record.run_id, execution.tool_run_id),
    )
    assert execution.result.status == ToolStatus.OK
    assert finding == {
        "title": "Exposed Environment File",
        "severity": "high",
        "confidence": "probable",
        "status": "probable",
        "url": "https://example.com/.env",
        "endpoint_id": endpoint_id,
        "tool_run_id": execution.tool_run_id,
    }
    assert artifact["type"] == "stdout"
    assert (record.run_dir / artifact["path"]).is_file()


def test_nuclei_command_supports_excluded_tags(tmp_path: Path) -> None:
    record, _, context, _ = make_context(tmp_path)
    command = nuclei.build_nuclei_command(
        "nuclei",
        {
            "url": "https://example.com",
            "endpoint_urls": [],
            "templates": [],
            "tags": ["exposure"],
            "exclude_tags": ["dos", "fuzz"],
            "severity": ["high"],
            "rate_limit": 2,
            "max_targets": 100,
        },
        ["https://example.com"],
        context,
    )

    assert "-exclude-tags" in command
    assert "dos,fuzz" in command
    assert record.run_id


def test_nuclei_input_splits_severity_values_from_tags(tmp_path: Path) -> None:
    _, _, context, executor = make_context(tmp_path)
    tool = executor.registry.get("nuclei")

    tool_input = tool.validate_input(
        {
            "url": "https://example.com",
            "tags": ["low", "medium", "info", "misconfig", "exposure"],
            "severity": ["high"],
            "max_targets": 100,
        }
    )

    assert tool_input["tags"] == ["misconfig", "exposure"]
    assert tool_input["severity"] == ["high", "low", "medium", "info"]
    assert tool_input["max_targets"] == 10
    assert context.run_id


def test_nuclei_target_selection_filters_low_value_urls(tmp_path: Path) -> None:
    _, _, context, _ = make_context(tmp_path, "https://example.com")
    targets = nuclei.select_targets(
        {
            "url": "https://example.com",
            "endpoint_urls": [
                "https://example.com/static/js/app.js",
                "https://example.com/review?bookid=1&access_token=" + "a" * 120,
                "https://example.com/login",
                "https://cdn.example.net/lib.js",
                "https://example.com/api/user?id=1",
            ],
            "max_targets": 20,
        },
        context,
    )

    assert "https://example.com" in targets
    assert "https://example.com/login" in targets
    assert "https://example.com/api/user?id=1" in targets
    assert all("/static/" not in item for item in targets)
    assert all("access_token" not in item for item in targets)


def test_nuclei_returns_partial_results_when_later_batch_times_out(
    tmp_path: Path,
    monkeypatch,
) -> None:
    _, _, context, executor = make_context(tmp_path)
    monkeypatch.setattr(nuclei, "find_nuclei", lambda: "nuclei")
    calls = {"count": 0}

    def fake_run_command(command, timeout):
        calls["count"] += 1
        if calls["count"] == 1:
            return subprocess.CompletedProcess(command, 0, sample_nuclei_jsonl(), "")
        raise TimeoutError("batch timed out")

    monkeypatch.setattr(nuclei, "run_command", fake_run_command)

    execution = executor.execute(
        "nuclei",
        {
            "url": "https://example.com",
            "endpoint_urls": [f"https://example.com/path-{index}" for index in range(8)],
            "templates": ["exposures/files/.env.yaml"],
            "tags": ["exposure"],
            "severity": ["high"],
            "max_targets": 10,
        },
        context,
    )

    summaries = [
        item
        for item in execution.result.output.get("observations", [])
        if item.get("type") == "nuclei_summary"
    ]
    assert execution.result.status == ToolStatus.OK
    assert execution.result.output["findings"]
    assert summaries[-1]["value"]["partial"] is True
    assert summaries[-1]["value"]["timed_out_batches"] == 1


def test_nuclei_defers_broad_multi_target_scan_in_interactive_mode(
    tmp_path: Path,
    monkeypatch,
) -> None:
    _, _, context, executor = make_context(tmp_path)
    monkeypatch.setattr(nuclei, "find_nuclei", lambda: "nuclei")

    execution = executor.execute(
        "nuclei",
        {
            "url": "https://example.com",
            "endpoint_urls": [f"https://example.com/path-{index}" for index in range(5)],
            "tags": ["exposure", "misconfig", "cve"],
            "severity": ["low", "medium", "high"],
            "max_targets": 10,
        },
        context,
    )

    assert execution.result.status == ToolStatus.SKIPPED
    assert execution.result.error_type == ToolErrorType.PERMISSION_DENIED
    assert "nuclei deferred" in str(execution.result.message)


def test_nuclei_defers_tag_scan_in_interactive_mode_even_for_single_target(
    tmp_path: Path,
    monkeypatch,
) -> None:
    _, _, context, executor = make_context(tmp_path)
    monkeypatch.setattr(nuclei, "find_nuclei", lambda: "nuclei")

    execution = executor.execute(
        "nuclei",
        {
            "url": "https://example.com",
            "tags": ["exposure"],
            "severity": ["low", "medium", "high"],
            "interactive_mode": True,
        },
        context,
    )

    assert execution.result.status == ToolStatus.SKIPPED
    assert execution.result.error_type == ToolErrorType.PERMISSION_DENIED
    assert "explicit nuclei templates" in str(execution.result.message)


def test_nuclei_reports_missing_binary(tmp_path: Path, monkeypatch) -> None:
    _, _, context, executor = make_context(tmp_path)
    monkeypatch.setattr(nuclei, "find_nuclei", lambda: None)

    execution = executor.execute("nuclei", {"url": "https://example.com"}, context)

    assert execution.result.status == ToolStatus.ERROR
    assert execution.result.error_type == ToolErrorType.TOOL_MISSING


def test_nuclei_scan_cli_requires_approval(tmp_path: Path) -> None:
    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        f"app:\n  runs_dir: {tmp_path / 'runs'}\n",
        encoding="utf-8",
    )
    config = load_config(config_path, project_root=tmp_path)
    scope = build_scope("https://example.com", config.safety)
    record = create_run("https://example.com", config, scope=scope.to_dict())

    result = CliRunner().invoke(
        app,
        ["nuclei-scan", record.run_id, "--config", str(config_path)],
    )

    assert result.exit_code == 2
    assert "requires --approved" in result.output


def test_nuclei_scan_cli_runs_with_mocked_binary(tmp_path: Path, monkeypatch) -> None:
    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        f"app:\n  runs_dir: {tmp_path / 'runs'}\n",
        encoding="utf-8",
    )
    config = load_config(config_path, project_root=tmp_path)
    scope = build_scope("https://example.com", config.safety)
    record = create_run("https://example.com", config, scope=scope.to_dict())
    store = MemoryStore(record.db_path)
    store.insert_endpoint(record.run_id, "https://example.com/.env", "test")
    monkeypatch.setattr(nuclei, "find_nuclei", lambda: "nuclei")
    monkeypatch.setattr(
        nuclei,
        "run_command",
        lambda command, timeout: subprocess.CompletedProcess(command, 0, sample_nuclei_jsonl(), ""),
    )

    result = CliRunner().invoke(
        app,
        ["nuclei-scan", record.run_id, "--approved", "--config", str(config_path)],
    )

    finding_count = store.fetch_one(
        "SELECT COUNT(*) AS count FROM findings WHERE run_id = ?",
        (record.run_id,),
    )
    selection_plan = store.fetch_one(
        "SELECT value_json FROM observations WHERE run_id = ? AND type = ?",
        (record.run_id, "nuclei_template_plan"),
    )
    assert result.exit_code == 0
    assert "Nuclei Scan Results" in result.output
    assert "selection_mode" in result.output
    assert finding_count == {"count": 1}
    assert selection_plan is not None
