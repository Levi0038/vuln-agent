from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from vuln_agent.agent.planner import AgentIntent
from vuln_agent.analysis.history import compare_runs, find_latest_baseline_run
from vuln_agent.analysis.openapi import extract_openapi_endpoints, load_openapi_document
from vuln_agent.config import AppConfig
from vuln_agent.graph import WorkflowOptions, run_workflow
from vuln_agent.memory import MemoryStore
from vuln_agent.reporting import build_report_data, write_json_report, write_markdown_report
from vuln_agent.runs import create_run, load_run
from vuln_agent.safety import RateLimit, RiskPolicy, build_scope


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


def run_agent_intent(intent: AgentIntent, config: AppConfig) -> AgentRunResult:
    if intent.needs_clarification:
        raise ValueError(intent.clarification_question or "任务信息不足。")
    if not intent.target:
        raise ValueError("任务中没有可测试目标。")
    if not intent.authorization_ack:
        raise ValueError("未确认授权，拒绝启动扫描。")

    scope = build_scope(intent.target, config.safety)
    record = create_run(
        target=scope.target.normalized,
        config=config,
        scope=scope.to_dict(),
        risk_policy=RiskPolicy.from_config(config.safety).to_dict(),
        rate_limit=RateLimit.from_config(config.safety).to_dict(),
    )
    store = MemoryStore(record.db_path)
    notes: list[str] = []

    if intent.openapi_source:
        imported = import_openapi_for_run(store, record.run_id, intent.openapi_source, scope.target.normalized)
        notes.append(f"OpenAPI imported: {imported['endpoints']} endpoints, {imported['parameters']} parameters")

    approved_active = intent.scan_profile in {"standard", "full"}
    external_tools = intent.external_tools or intent.scan_profile == "full"
    nuclei = intent.nuclei or intent.scan_profile == "full"
    if intent.allow_unsafe_methods:
        notes.append("Unsafe methods were requested but are not enabled by the v0.1 agent runner.")

    state = run_workflow(
        run_id=record.run_id,
        target=record.target,
        run_dir=record.run_dir,
        store=store,
        config=config,
        scope=scope,
        options=WorkflowOptions(
            approved_active=approved_active,
            external_tools=external_tools,
            run_nuclei=nuclei,
        ),
        resume=False,
    )
    if state.error:
        notes.append(f"Workflow entered error recovery: {state.error.get('message')}")

    history_summary = None
    metadata = load_run(record.run_id, config)
    if intent.compare_history:
        baseline = find_latest_baseline_run(config.runs_dir, record.run_id, record.target)
        if baseline is not None:
            history = compare_runs(store, record.run_id, baseline)
            store.insert_observation(
                run_id=record.run_id,
                source_tool="agent",
                observation_type="history_compare",
                value=history,
                confidence=1.0,
            )
            history_summary = history["summary"]

    report_markdown = None
    report_json = None
    report_data = build_report_data(store, record.run_id, metadata)
    if intent.generate_report:
        report_markdown = write_markdown_report(report_data, record.run_dir / "report.md")
        report_json = write_json_report(report_data, record.run_dir / "report.json")

    run = store.get_run(record.run_id) or {}
    return AgentRunResult(
        run_id=record.run_id,
        target=record.target,
        status=str(run.get("status") or "unknown"),
        run_dir=record.run_dir,
        report_markdown=report_markdown,
        report_json=report_json,
        findings=int(report_data["findings"]["total"]),
        tool_failures=len(report_data["failures_and_limitations"]["failed_tools"]),
        history_summary=history_summary,
        notes=notes,
    )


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
