import json
from pathlib import Path

from vuln_agent.config import load_config
from vuln_agent.memory import MemoryStore
from vuln_agent.runs import create_run
from vuln_agent.safety import RiskPolicy, build_scope
from vuln_agent.tools import ToolCallContext, ToolErrorType, ToolExecutor, ToolStatus, default_registry


def make_tool_context(tmp_path: Path):
    config = load_config(project_root=tmp_path)
    scope = build_scope("https://example.com", config.safety)
    record = create_run(
        "https://example.com",
        config,
        scope=scope.to_dict(),
        risk_policy=RiskPolicy.from_config(config.safety).to_dict(),
    )
    store = MemoryStore(record.db_path)
    context = ToolCallContext(
        run_id=record.run_id,
        run_dir=record.run_dir,
        scope=scope,
    )
    return config, record, store, scope, context


def test_default_registry_lists_stage3_tools() -> None:
    registry = default_registry()

    assert registry.names() == [
        "active_scope_check",
        "advanced_vuln_scan",
        "asset_discovery",
        "business_logic",
        "ctf_dirsearch",
        "ctf_fscan",
        "ctf_httpx",
        "ctf_katana",
        "ctf_nuclei",
        "ctf_tools_inventory",
        "dns_probe",
        "echo_discovery",
        "failing_tool",
        "katana",
        "llm_payload_probe",
        "nmap",
        "nuclei",
        "pd_httpx",
        "playwright_crawl",
        "port_scan",
        "robots_probe",
        "safe_scan",
        "site_crawl",
        "sitemap_probe",
        "swagger_probe",
        "tls_probe",
        "web_probe",
    ]


def test_executor_runs_tool_and_persists_result_entities(tmp_path: Path) -> None:
    config, record, store, _, context = make_tool_context(tmp_path)
    executor = ToolExecutor(default_registry(), store, RiskPolicy.from_config(config.safety))

    execution = executor.execute(
        "echo_discovery",
        {"host": "api.example.com", "scheme": "https"},
        context,
    )

    assert execution.result.status == ToolStatus.OK
    tool_run = store.fetch_one(
        "SELECT status, stdout_path, parsed_json FROM tool_runs WHERE id = ?",
        (execution.tool_run_id,),
    )
    asset = store.fetch_one(
        "SELECT host, scope_status, source FROM assets WHERE host = ?",
        ("api.example.com",),
    )
    observation = store.fetch_one(
        "SELECT source_tool, type FROM observations WHERE run_id = ? AND source_tool = ?",
        (record.run_id, "echo_discovery"),
    )

    assert tool_run["status"] == "ok"
    assert tool_run["stdout_path"].endswith(".stdout.txt")
    assert json.loads(tool_run["parsed_json"])["output"]["assets"][0]["host"] == "api.example.com"
    assert asset == {
        "host": "api.example.com",
        "scope_status": "in_scope",
        "source": "echo_discovery",
    }
    assert observation == {"source_tool": "echo_discovery", "type": "stage3_echo"}
    assert (record.run_dir / execution.stdout_path).is_file()


def test_discovery_tool_can_emit_candidate_assets(tmp_path: Path) -> None:
    config, _, store, _, context = make_tool_context(tmp_path)
    executor = ToolExecutor(default_registry(), store, RiskPolicy.from_config(config.safety))

    execution = executor.execute(
        "echo_discovery",
        {"host": "other.example.net", "scheme": "https"},
        context,
    )

    asset = store.fetch_one(
        "SELECT host, scope_status, source FROM assets WHERE host = ?",
        ("other.example.net",),
    )
    assert execution.result.status == ToolStatus.OK
    assert asset == {
        "host": "other.example.net",
        "scope_status": "candidate",
        "source": "echo_discovery",
    }


def test_executor_records_tool_failure_without_crashing(tmp_path: Path) -> None:
    config, _, store, _, context = make_tool_context(tmp_path)
    executor = ToolExecutor(default_registry(), store, RiskPolicy.from_config(config.safety))

    execution = executor.execute("failing_tool", {}, context)

    assert execution.result.status == ToolStatus.ERROR
    assert execution.result.error_type == ToolErrorType.UNKNOWN
    tool_run = store.fetch_one(
        "SELECT status, error_type FROM tool_runs WHERE id = ?",
        (execution.tool_run_id,),
    )
    assert tool_run == {"status": "error", "error_type": "unknown"}


def test_executor_blocks_active_tool_without_policy_or_scope(tmp_path: Path) -> None:
    config, _, store, _, context = make_tool_context(tmp_path)
    executor = ToolExecutor(default_registry(), store, RiskPolicy.from_config(config.safety))

    denied = executor.execute(
        "active_scope_check",
        {"url": "https://example.com/admin"},
        context,
    )
    out_of_scope_context = ToolCallContext(
        run_id=context.run_id,
        run_dir=context.run_dir,
        scope=context.scope,
        approved=True,
    )
    active_policy = RiskPolicy(allow_passive=True, allow_active=True, allow_intrusive=False)
    active_executor = ToolExecutor(default_registry(), store, active_policy)
    out_of_scope = active_executor.execute(
        "active_scope_check",
        {"url": "https://other.example.net/admin"},
        out_of_scope_context,
    )

    assert denied.result.status == ToolStatus.SKIPPED
    assert denied.result.error_type == ToolErrorType.PERMISSION_DENIED
    assert out_of_scope.result.status == ToolStatus.SKIPPED
    assert out_of_scope.result.error_type == ToolErrorType.OUT_OF_SCOPE


def test_active_tool_can_consume_in_scope_target_when_allowed_and_approved(tmp_path: Path) -> None:
    _, record, store, _, context = make_tool_context(tmp_path)
    active_context = ToolCallContext(
        run_id=context.run_id,
        run_dir=context.run_dir,
        scope=context.scope,
        approved=True,
    )
    active_policy = RiskPolicy(allow_passive=True, allow_active=True, allow_intrusive=False)
    executor = ToolExecutor(default_registry(), store, active_policy)

    execution = executor.execute(
        "active_scope_check",
        {"url": "https://example.com/admin"},
        active_context,
    )

    endpoint = store.fetch_one(
        "SELECT method, url, source FROM endpoints WHERE run_id = ? AND url = ?",
        (record.run_id, "https://example.com/admin"),
    )
    assert execution.result.status == ToolStatus.OK
    assert endpoint == {
        "method": "GET",
        "url": "https://example.com/admin",
        "source": "active_scope_check",
    }


def test_executor_records_missing_tool(tmp_path: Path) -> None:
    config, _, store, _, context = make_tool_context(tmp_path)
    executor = ToolExecutor(default_registry(), store, RiskPolicy.from_config(config.safety))

    execution = executor.execute("missing_tool", {}, context)

    assert execution.result.status == ToolStatus.SKIPPED
    assert execution.result.error_type == ToolErrorType.TOOL_MISSING
