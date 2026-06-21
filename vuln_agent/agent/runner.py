from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from vuln_agent.agent.planner import AgentAction, ConversationPlanner
from vuln_agent.analysis.history import compare_runs, find_latest_baseline_run
from vuln_agent.analysis.llm_reasoning import (
    build_llm_safe_context,
    build_tool_catalog,
    persist_llm_finding_hypotheses,
    persist_reflection_finding_hypotheses,
)
from vuln_agent.analysis.openapi import extract_openapi_endpoints, load_openapi_document
from vuln_agent.analysis.traffic_import import load_traffic_requests, persist_imported_requests
from vuln_agent.config import AppConfig
from vuln_agent.graph import WorkflowOptions, run_workflow
from vuln_agent.memory import MemoryStore
from vuln_agent.reporting import build_report_data, write_json_report, write_markdown_report
from vuln_agent.runs import create_run, load_run
from vuln_agent.safety import RateLimit, RiskPolicy, build_scope
from vuln_agent.tools import ToolCallContext, ToolExecutor, default_registry


@dataclass(frozen=True)
class AgentRunResult:
    run_id: str
    target: str
    status: str
    run_dir: Path
    report_markdown: Path | None = None
    report_json: Path | None = None
    findings: int = 0
    tool_failures: int = 0
    history_summary: dict[str, Any] | None = None
    notes: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class AgentConversationResult:
    run_result: AgentRunResult | None = None
    needs_input: bool = False
    user_message: str | None = None
    action_trace: list[dict[str, Any]] = field(default_factory=list)


def run_agent_conversation(
    planner: ConversationPlanner,
    user_message: str,
    config: AppConfig,
    max_steps: int = 8,
) -> AgentConversationResult:
    state: dict[str, Any] = {
        "run_id": None,
        "target": None,
        "memory": {},
        "completed_actions": [],
        "last_result": None,
        "available_tools": [
            "init_run",
            "import_openapi",
            "import_traffic",
            "run_tool",
            "run_workflow",
            "reflect",
            "generate_report",
            "compare_history",
            "finish",
        ],
    }
    notes: list[str] = []
    action_trace: list[dict[str, Any]] = []
    last_run_id: str | None = None

    for _ in range(max_steps):
        action = planner.next_action(user_message, state)
        trace_item = {
            "action": action.action,
            "parameters": redact_action_parameters(action.parameters),
            "reasoning": action.reasoning,
        }
        action_trace.append(trace_item)
        state["completed_actions"] = [*state["completed_actions"], trace_item]

        if action.action == "ask_user":
            return AgentConversationResult(
                needs_input=True,
                user_message=str(action.parameters.get("message") or "请补充目标和授权信息。"),
                action_trace=action_trace,
            )

        if action.action == "init_run":
            last_run_id = execute_init_run(action, config, notes)
        elif action.action == "import_openapi":
            last_run_id = require_run_id(state, last_run_id)
            execute_openapi_import(action, config, last_run_id, notes)
        elif action.action == "import_traffic":
            last_run_id = require_run_id(state, last_run_id)
            execute_traffic_import(action, config, last_run_id, notes)
        elif action.action == "run_tool":
            last_run_id = require_run_id(state, last_run_id)
            execute_tool_action(action, config, last_run_id, notes)
        elif action.action == "run_workflow":
            last_run_id = require_run_id(state, last_run_id)
            execute_workflow_action(action, config, last_run_id, notes)
        elif action.action == "reflect":
            last_run_id = require_run_id(state, last_run_id)
            execute_reflection_action(planner, user_message, state, config, last_run_id, notes)
        elif action.action == "generate_report":
            last_run_id = require_run_id(state, last_run_id)
            generate_report_for_run(config, last_run_id)
        elif action.action == "compare_history":
            last_run_id = require_run_id(state, last_run_id)
            execute_history_compare(config, last_run_id, notes)
        elif action.action == "finish":
            if last_run_id is None:
                return AgentConversationResult(
                    needs_input=True,
                    user_message=str(action.parameters.get("message") or "还没有可汇总的扫描任务。"),
                    action_trace=action_trace,
                )
            return AgentConversationResult(
                run_result=build_agent_result(config, last_run_id, notes),
                action_trace=action_trace,
            )

        if last_run_id is not None:
            state.update(build_agent_state(config, last_run_id))

    if last_run_id is None:
        return AgentConversationResult(
            needs_input=True,
            user_message="LLM 没有在步数限制内创建扫描任务，请重新说明目标和授权情况。",
            action_trace=action_trace,
        )
    return AgentConversationResult(
        run_result=build_agent_result(config, last_run_id, notes),
        action_trace=action_trace,
    )


def execute_init_run(action: AgentAction, config: AppConfig, notes: list[str]) -> str:
    target = clean_parameter(action.parameters.get("target"))
    if not target:
        raise ValueError("LLM 未提供可测试目标。")
    if not bool(action.parameters.get("authorization_ack", False)):
        raise ValueError("LLM 未确认授权，拒绝创建扫描任务。")
    scope = build_scope(target, config.safety)
    record = create_run(
        target=scope.target.normalized,
        config=config,
        scope=scope.to_dict(),
        risk_policy=RiskPolicy.from_config(config.safety).to_dict(),
        rate_limit=RateLimit.from_config(config.safety).to_dict(),
    )
    notes.append(f"LLM action init_run created {record.run_id}")
    return record.run_id


def execute_openapi_import(
    action: AgentAction,
    config: AppConfig,
    run_id: str,
    notes: list[str],
) -> None:
    source = clean_parameter(action.parameters.get("openapi_source"))
    if not source:
        notes.append("LLM chose import_openapi but did not provide openapi_source.")
        return
    metadata = load_run(run_id, config)
    store = MemoryStore(Path(str(metadata["db_path"])))
    imported = import_openapi_for_run(store, run_id, source, str(metadata["target"]))
    notes.append(f"OpenAPI imported: {imported['endpoints']} endpoints, {imported['parameters']} parameters")


def execute_traffic_import(
    action: AgentAction,
    config: AppConfig,
    run_id: str,
    notes: list[str],
) -> None:
    source = clean_parameter(action.parameters.get("traffic_source"))
    if not source:
        notes.append("LLM chose import_traffic but did not provide traffic_source.")
        return
    metadata = load_run(run_id, config)
    store = MemoryStore(Path(str(metadata["db_path"])))
    requests = load_traffic_requests(Path(source))
    imported = persist_imported_requests(store, run_id, requests)
    notes.append(
        "Traffic imported: "
        f"{imported['requests']} requests, {imported['endpoints']} endpoints, "
        f"{imported['parameters']} parameters"
    )


def execute_workflow_action(
    action: AgentAction,
    config: AppConfig,
    run_id: str,
    notes: list[str],
) -> None:
    metadata = load_run(run_id, config)
    store = MemoryStore(Path(str(metadata["db_path"])))
    scope = build_scope(str(metadata["target"]), config.safety)
    scan_profile = str(action.parameters.get("scan_profile") or "standard").lower()
    external_tools = bool(action.parameters.get("external_tools", False)) or scan_profile == "full"
    nuclei = bool(action.parameters.get("nuclei", False)) or scan_profile == "full"
    approved_active = scan_profile in {"standard", "full"}
    state = run_workflow(
        run_id=run_id,
        target=str(metadata["target"]),
        run_dir=Path(str(metadata["run_dir"])),
        store=store,
        config=config,
        scope=scope,
        options=WorkflowOptions(
            approved_active=approved_active,
            external_tools=external_tools,
            run_nuclei=nuclei,
        ),
        resume=True,
    )
    if state.error:
        notes.append(f"Workflow entered error recovery: {state.error.get('message')}")


def execute_tool_action(
    action: AgentAction,
    config: AppConfig,
    run_id: str,
    notes: list[str],
) -> None:
    tool_name = clean_parameter(action.parameters.get("tool_name"))
    if not tool_name:
        notes.append("LLM chose run_tool but did not provide tool_name.")
        return
    metadata = load_run(run_id, config)
    store = MemoryStore(Path(str(metadata["db_path"])))
    registry = default_registry()
    scope = build_scope(str(metadata["target"]), config.safety)
    raw_tool_input = action.parameters.get("tool_input")
    tool_input = raw_tool_input if isinstance(raw_tool_input, dict) else {}
    tool_input.setdefault("url", str(metadata["target"]))
    if tool_name in {"safe_scan", "advanced_vuln_scan", "nuclei"}:
        tool_input.setdefault("endpoint_urls", fetch_endpoint_urls(store, run_id))
    context = ToolCallContext(
        run_id=run_id,
        run_dir=Path(str(metadata["run_dir"])),
        scope=scope,
        approved=True,
    )
    executor = ToolExecutor(
        registry=registry,
        store=store,
        risk_policy=RiskPolicy(allow_passive=True, allow_active=True, allow_intrusive=False),
    )
    execution = executor.execute(tool_name, tool_input, context)
    notes.append(
        f"LLM action run_tool executed {tool_name}: "
        f"{execution.result.status.value} findings={len(execution.result.output.get('findings', []))}"
    )


def execute_reflection_action(
    planner: ConversationPlanner,
    user_message: str,
    state: dict[str, Any],
    config: AppConfig,
    run_id: str,
    notes: list[str],
) -> None:
    metadata = load_run(run_id, config)
    store = MemoryStore(Path(str(metadata["db_path"])))
    reflection = {}
    if hasattr(planner, "reflect"):
        reflection = planner.reflect(user_message, state)
    if not isinstance(reflection, dict):
        reflection = {}
    llm_hypothesis_count = persist_reflection_finding_hypotheses(store, run_id, reflection)
    hypothesis_count = persist_llm_finding_hypotheses(store, run_id)
    store.insert_observation(
        run_id=run_id,
        source_tool="agent_reasoning",
        observation_type="llm_reflection",
        value={
            "reflection": reflection,
            "llm_finding_hypotheses_recorded": llm_hypothesis_count,
            "finding_hypotheses_recorded": hypothesis_count,
            "strategy": reflection.get("parameters", {}).get("message") if isinstance(reflection.get("parameters"), dict) else reflection.get("reasoning"),
        },
        confidence=0.8,
    )
    notes.append(
        f"LLM reflection recorded with {llm_hypothesis_count} LLM hypotheses "
        f"and {hypothesis_count} fallback finding hypotheses."
    )


def execute_history_compare(config: AppConfig, run_id: str, notes: list[str]) -> None:
    metadata = load_run(run_id, config)
    store = MemoryStore(Path(str(metadata["db_path"])))
    baseline = find_latest_baseline_run(config.runs_dir, run_id, str(metadata.get("target")))
    if baseline is None:
        notes.append("No historical baseline run was available.")
        return
    history = compare_runs(store, run_id, baseline)
    store.insert_observation(
        run_id=run_id,
        source_tool="agent",
        observation_type="history_compare",
        value=history,
        confidence=1.0,
    )
    notes.append(f"History compare: {history['summary']}")


def generate_report_for_run(config: AppConfig, run_id: str) -> tuple[Path, Path]:
    metadata = load_run(run_id, config)
    store = MemoryStore(Path(str(metadata["db_path"])))
    persist_llm_finding_hypotheses(store, run_id)
    report_data = build_report_data(store, run_id, metadata)
    run_dir = Path(str(metadata["run_dir"]))
    return (
        write_markdown_report(report_data, run_dir / "report.md"),
        write_json_report(report_data, run_dir / "report.json"),
    )


def build_agent_state(config: AppConfig, run_id: str) -> dict[str, Any]:
    metadata = load_run(run_id, config)
    store = MemoryStore(Path(str(metadata["db_path"])))
    return {
        "run_id": run_id,
        "target": metadata.get("target"),
        "memory": summarize_run_memory(store, run_id),
        "llm_safe_context": build_llm_safe_context(store, run_id),
        "tool_catalog": build_tool_catalog(default_registry()),
        "last_result": "action completed",
    }


def summarize_run_memory(store: MemoryStore, run_id: str) -> dict[str, Any]:
    counts = {}
    for table in ("assets", "endpoints", "findings", "tool_runs", "observations"):
        row = store.fetch_one(f"SELECT COUNT(*) AS count FROM {table} WHERE run_id = ?", (run_id,))
        counts[table] = int(row["count"] if row else 0)
    parameter_count = store.fetch_one(
        """
        SELECT COUNT(*) AS count
        FROM parameters p
        JOIN endpoints e ON e.id = p.endpoint_id
        WHERE e.run_id = ?
        """,
        (run_id,),
    )
    counts["parameters"] = int(parameter_count["count"] if parameter_count else 0)
    failed_tools = store.fetch_one(
        """
        SELECT COUNT(*) AS count
        FROM tool_runs
        WHERE run_id = ? AND status != 'ok'
        """,
        (run_id,),
    )
    severity_rows = fetch_all(
        store,
        """
        SELECT severity, status, COUNT(*) AS count
        FROM findings
        WHERE run_id = ?
        GROUP BY severity, status
        ORDER BY severity, status
        """,
        (run_id,),
    )
    latest_step = store.latest_workflow_step(run_id)
    return {
        "counts": counts,
        "failed_tools": int(failed_tools["count"] if failed_tools else 0),
        "finding_groups": severity_rows,
        "latest_workflow_step": latest_step,
    }


def build_agent_result(config: AppConfig, run_id: str, notes: list[str]) -> AgentRunResult:
    metadata = load_run(run_id, config)
    store = MemoryStore(Path(str(metadata["db_path"])))
    report_markdown = Path(str(metadata["run_dir"])) / "report.md"
    report_json = Path(str(metadata["run_dir"])) / "report.json"
    if not report_markdown.exists() or not report_json.exists():
        report_markdown, report_json = generate_report_for_run(config, run_id)
    report_data = build_report_data(store, run_id, metadata)
    run = store.get_run(run_id) or {}
    return AgentRunResult(
        run_id=run_id,
        target=str(metadata["target"]),
        status=str(run.get("status") or metadata.get("status") or "unknown"),
        run_dir=Path(str(metadata["run_dir"])),
        report_markdown=report_markdown,
        report_json=report_json,
        findings=int(report_data["findings"]["total"]),
        tool_failures=len(report_data["failures_and_limitations"]["failed_tools"]),
        notes=notes,
    )


def require_run_id(state: dict[str, Any], last_run_id: str | None) -> str:
    run_id = last_run_id or state.get("run_id")
    if not run_id:
        raise ValueError("LLM 在创建 run 之前调用了后续动作。")
    return str(run_id)


def clean_parameter(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    if not text or text.lower() in {"null", "none", "-"}:
        return None
    return text


def redact_action_parameters(parameters: dict[str, Any]) -> dict[str, Any]:
    redacted = dict(parameters)
    for key in list(redacted):
        if any(token in key.lower() for token in ("cookie", "token", "secret", "password", "key")):
            redacted[key] = "<redacted>"
    return redacted


def fetch_all(store: MemoryStore, query: str, params: tuple[Any, ...]) -> list[dict[str, Any]]:
    with store.connect() as connection:
        return [dict(row) for row in connection.execute(query, params).fetchall()]


def fetch_endpoint_urls(store: MemoryStore, run_id: str) -> list[str]:
    return [
        str(row["url"])
        for row in fetch_all(
            store,
            """
            SELECT DISTINCT url
            FROM endpoints
            WHERE run_id = ?
            ORDER BY id
            LIMIT 500
            """,
            (run_id,),
        )
    ]


def import_openapi_for_run(
    store: MemoryStore,
    run_id: str,
    source: str,
    base_url: str,
) -> dict[str, int]:
    document = load_openapi_document(source)
    endpoints = extract_openapi_endpoints(document, base_url)
    endpoint_count = 0
    parameter_count = 0
    for endpoint in endpoints:
        endpoint_id = store.insert_endpoint(
            run_id=run_id,
            method=endpoint.method,
            url=endpoint.url,
            source="agent_openapi_import",
        )
        endpoint_count += 1
        for parameter in endpoint.parameters:
            store.insert_parameter(
                endpoint_id=endpoint_id,
                name=str(parameter["name"]),
                location=str(parameter["location"]),
                sample_value=parameter.get("sample_value"),
                inferred_type=parameter.get("inferred_type"),
            )
            parameter_count += 1
    store.insert_observation(
        run_id=run_id,
        source_tool="agent",
        observation_type="openapi_import_summary",
        value={"source": source, "endpoints": endpoint_count, "parameters": parameter_count},
        confidence=0.9,
    )
    return {"endpoints": endpoint_count, "parameters": parameter_count}
