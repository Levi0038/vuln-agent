from __future__ import annotations

from pathlib import Path
from typing import Any

from vuln_agent.analysis.attack_surface import build_attack_surface, persist_attack_surface
from vuln_agent.analysis.template_selector import select_nuclei_templates
from vuln_agent.analysis.traffic_import import enrich_endpoints_with_imported_requests
from vuln_agent.auth import load_auth_profiles
from vuln_agent.graph.states import WorkflowNode, WorkflowState
from vuln_agent.safety import RiskPolicy
from vuln_agent.tools import ToolCallContext, ToolExecutor, default_registry


def run_node(node: WorkflowNode, state: WorkflowState) -> dict[str, Any]:
    if state.options.fail_at == node:
        raise RuntimeError(f"intentional workflow failure at {node.value}")
    handlers = {
        WorkflowNode.INIT: init_node,
        WorkflowNode.SCOPE_CHECK: scope_node,
        WorkflowNode.PASSIVE_RECON: passive_recon_node,
        WorkflowNode.ACTIVE_RECON: active_recon_node,
        WorkflowNode.CRAWL: crawl_node,
        WorkflowNode.SURFACE_MODEL: surface_node,
        WorkflowNode.SCAN_PLAN: scan_plan_node,
        WorkflowNode.SAFE_SCAN: safe_scan_node,
        WorkflowNode.BUSINESS_SCAN: business_scan_node,
        WorkflowNode.VERIFY: verify_node,
        WorkflowNode.TRIAGE: triage_node,
        WorkflowNode.REPORT: report_node,
        WorkflowNode.DONE: done_node,
    }
    return handlers[node](state)


def init_node(state: WorkflowState) -> dict[str, Any]:
    state.store.update_run_status(state.run_id, "workflow_running")
    return {"status": "workflow initialized"}


def scope_node(state: WorkflowState) -> dict[str, Any]:
    value = {
        "target": state.scope.target.normalized,
        "mode": state.scope.mode,
        "allowed_domains": list(state.scope.allowed_domains),
        "allowed_ips": list(state.scope.allowed_ips),
        "active_testing_requires_in_scope": state.scope.active_testing_requires_in_scope,
    }
    state.store.insert_observation(
        run_id=state.run_id,
        source_tool="workflow",
        observation_type="scope_check",
        value=value,
        confidence=1.0,
    )
    return value


def passive_recon_node(state: WorkflowState) -> dict[str, Any]:
    tool_inputs: list[tuple[str, dict[str, Any]]] = [
        ("web_probe", {"url": state.target}),
        ("dns_probe", {"url": state.target}),
        ("robots_probe", {"url": state.target}),
        ("sitemap_probe", {"url": state.target}),
    ]
    if state.target.startswith("https://"):
        tool_inputs.append(("tls_probe", {"url": state.target}))
    return execute_tools(state, tool_inputs, approved=False)


def active_recon_node(state: WorkflowState) -> dict[str, Any]:
    if not state.options.external_tools:
        return persist_skip(state, "active_recon", "external tools disabled")
    tool_inputs = [
        ("pd_httpx", {"url": state.target}),
        ("port_scan", {"url": state.target}),
    ]
    return execute_tools(state, tool_inputs, approved=state.options.approved_active)


def crawl_node(state: WorkflowState) -> dict[str, Any]:
    tool_inputs: list[tuple[str, dict[str, Any]]] = [("site_crawl", {"url": state.target})]
    if state.options.prefer_browser_crawl:
        tool_inputs.append(
            ("playwright_crawl", {"url": state.options.spa_url or state.target})
        )
    if state.options.external_tools:
        tool_inputs.append(("katana", {"url": state.target, "depth": 2}))
        tool_inputs.append(("swagger_probe", {"url": state.target}))
        if not state.options.prefer_browser_crawl:
            tool_inputs.append(("playwright_crawl", {"url": state.target}))
    return execute_tools(state, tool_inputs, approved=False)


def surface_node(state: WorkflowState) -> dict[str, Any]:
    observation_id = persist_attack_surface(state.store, state.run_id)
    surface = build_attack_surface(state.store, state.run_id)
    return {
        "observation_id": observation_id,
        "endpoint_count": surface["endpoint_count"],
        "parameter_count": surface["parameter_count"],
    }


def scan_plan_node(state: WorkflowState) -> dict[str, Any]:
    nuclei_config = state.config.nuclei
    selection_plan = select_nuclei_templates(
        store=state.store,
        run_id=state.run_id,
        nuclei_config=nuclei_config,
        project_root=state.config.project_root,
    )
    value = selection_plan.to_observation()
    state.store.insert_observation(
        run_id=state.run_id,
        source_tool="workflow",
        observation_type="scan_plan",
        value=value,
        confidence=0.85,
    )
    return {
        "mode": selection_plan.mode,
        "selected_templates": len(selection_plan.templates),
        "selected_tags": selection_plan.tags,
    }


def second_stage_candidates(store: Any, run_id: str) -> dict[str, Any]:
    endpoints = fetch_endpoint_urls(store, run_id)
    interesting = []
    for url in endpoints:
        lowered = url.lower()
        if any(
            token in lowered
            for token in (
                "login",
                "auth",
                "student",
                "teacher",
                "admin",
                "upload",
                "/api/",
                "graphql",
                "swagger",
                "openapi",
            )
        ):
            interesting.append(url)
    return {
        "interesting_endpoints": interesting[:100],
        "needs_auth_context": any(
            any(token in url.lower() for token in ("login", "auth", "student", "teacher"))
            for url in interesting
        ),
        "has_upload_surface": any("upload" in url.lower() for url in interesting),
        "has_api_surface": any("/api/" in url.lower() or "graphql" in url.lower() for url in interesting),
    }


def safe_scan_node(state: WorkflowState) -> dict[str, Any]:
    if not state.options.approved_active:
        return persist_skip(state, "safe_scan", "active scan approval missing")
    endpoint_urls = fetch_endpoint_urls(state.store, state.run_id)
    second_stage = second_stage_candidates(state.store, state.run_id)
    if second_stage["interesting_endpoints"]:
        state.store.insert_observation(
            run_id=state.run_id,
            source_tool="workflow",
            observation_type="second_stage_plan",
            value={
                **second_stage,
                "strategy": "Run targeted low-risk validation on login/upload/API surfaces and request auth traffic if needed.",
            },
            confidence=0.9,
        )
    tool_inputs: list[tuple[str, dict[str, Any]]] = [
        ("safe_scan", {"url": state.target, "endpoint_urls": endpoint_urls}),
        ("advanced_vuln_scan", {"url": state.target, "endpoint_urls": endpoint_urls}),
    ]
    if second_stage["interesting_endpoints"]:
        tool_inputs.append(
            (
                "advanced_vuln_scan",
                {
                    "url": state.target,
                    "endpoint_urls": second_stage["interesting_endpoints"],
                    "phase": "second_stage_targeted",
                },
            )
        )
    if state.options.run_nuclei:
        nuclei_config = state.config.nuclei
        plan = select_nuclei_templates(
            store=state.store,
            run_id=state.run_id,
            nuclei_config=nuclei_config,
            project_root=state.config.project_root,
        )
        tool_inputs.append(
            (
                "nuclei",
                {
                    "url": state.target,
                    "endpoint_urls": endpoint_urls,
                    "templates": plan.templates,
                    "tags": plan.tags,
                    "exclude_tags": plan.exclude_tags,
                    "severity": nuclei_config.get("severity", []),
                    "rate_limit": nuclei_config.get("rate_limit", 2),
                    "max_targets": nuclei_config.get("max_targets", 100),
                    "interactive_mode": True,
                },
            )
        )
    return execute_tools(state, tool_inputs, approved=True)


def business_scan_node(state: WorkflowState) -> dict[str, Any]:
    if not state.options.approved_active:
        return persist_skip(state, "business_scan", "active scan approval missing")
    try:
        profiles = load_auth_profiles(state.config.auth, state.config.project_root)
    except ValueError as exc:
        return persist_skip(state, "business_scan", str(exc))
    if len(profiles) < 2:
        return persist_skip(state, "business_scan", "at least two auth profiles are required")

    auth_config = state.config.auth
    mutation_config = auth_config.get("parameter_mutation", {})
    if not isinstance(mutation_config, dict):
        mutation_config = {}
    context = ToolCallContext(
        run_id=state.run_id,
        run_dir=state.run_dir,
        scope=state.scope,
        approved=True,
        auth_profiles=profiles,
    )
    executor = ToolExecutor(
        registry=default_registry(),
        store=state.store,
        risk_policy=RiskPolicy(
            allow_passive=True,
            allow_active=True,
            allow_intrusive=False,
        ),
    )
    execution = executor.execute(
        "business_logic",
        {
            "url": state.target,
            "endpoints": fetch_endpoints(state.store, state.run_id),
            "profile_names": sorted(profiles),
            "allow_unsafe_methods": bool(auth_config.get("allow_unsafe_methods", False)),
            "parameter_mutation": bool(mutation_config.get("enabled", True)),
            "max_mutations_per_endpoint": int(
                mutation_config.get("max_mutations_per_endpoint", 3)
            ),
            "max_endpoints": int(auth_config.get("max_replay_endpoints", 100)),
        },
        context,
    )
    return {
        "tool": "business_logic",
        "tool_run_id": execution.tool_run_id,
        "status": execution.result.status.value,
        "error_type": execution.result.error_type.value if execution.result.error_type else None,
        "findings": len(execution.result.output.get("findings", [])),
    }


def verify_node(state: WorkflowState) -> dict[str, Any]:
    row = state.store.fetch_one(
        """
        SELECT
            COUNT(*) AS total,
            SUM(CASE WHEN verified_at IS NOT NULL THEN 1 ELSE 0 END) AS verified,
            SUM(CASE WHEN status = 'confirmed' THEN 1 ELSE 0 END) AS confirmed,
            SUM(CASE WHEN status = 'probable' THEN 1 ELSE 0 END) AS probable
        FROM findings
        WHERE run_id = ?
        """,
        (state.run_id,),
    )
    value = dict(row or {})
    state.store.insert_observation(
        run_id=state.run_id,
        source_tool="workflow",
        observation_type="verify_summary",
        value=value,
        confidence=1.0,
    )
    return value


def triage_node(state: WorkflowState) -> dict[str, Any]:
    rows = fetch_all(
        state.store,
        """
        SELECT severity, status, COUNT(*) AS count
        FROM findings
        WHERE run_id = ?
        GROUP BY severity, status
        ORDER BY severity, status
        """,
        (state.run_id,),
    )
    value = {"finding_groups": rows}
    state.store.insert_observation(
        run_id=state.run_id,
        source_tool="workflow",
        observation_type="triage_summary",
        value=value,
        confidence=0.9,
    )
    return value


def report_node(state: WorkflowState) -> dict[str, Any]:
    row = state.store.fetch_one(
        "SELECT COUNT(*) AS count FROM findings WHERE run_id = ?",
        (state.run_id,),
    )
    value = {
        "report_ready": True,
        "finding_count": int(row["count"] if row else 0),
        "report_path": str(Path(state.run_dir) / "report.md"),
    }
    state.store.insert_observation(
        run_id=state.run_id,
        source_tool="workflow",
        observation_type="report_plan",
        value=value,
        confidence=0.8,
    )
    return value


def done_node(state: WorkflowState) -> dict[str, Any]:
    state.store.update_run_status(state.run_id, "done", finished=True)
    return {"status": "done"}


def execute_tools(
    state: WorkflowState,
    tool_inputs: list[tuple[str, dict[str, Any]]],
    approved: bool,
) -> dict[str, Any]:
    context = ToolCallContext(
        run_id=state.run_id,
        run_dir=state.run_dir,
        scope=state.scope,
        approved=approved,
    )
    executor = ToolExecutor(
        registry=default_registry(),
        store=state.store,
        risk_policy=RiskPolicy(
            allow_passive=True,
            allow_active=approved,
            allow_intrusive=False,
        ),
    )
    results = []
    for tool_name, tool_input in tool_inputs:
        emit_node_progress(
            state,
            "workflow_tool_started",
            tool=tool_name,
            message=f"开始执行工具 {tool_name}",
        )
        execution = executor.execute(tool_name, tool_input, context)
        entity_counts = summarize_tool_result(execution.result.output)
        highlights = summarize_security_highlights(execution.result.output)
        emit_node_progress(
            state,
            "workflow_tool_finished",
            tool=tool_name,
            tool_run_id=execution.tool_run_id,
            status=execution.result.status.value,
            error_type=execution.result.error_type.value if execution.result.error_type else None,
            counts=entity_counts,
            highlights=highlights,
            message=f"工具 {tool_name} 执行完成",
        )
        results.append(
            {
                "tool": tool_name,
                "tool_run_id": execution.tool_run_id,
                "status": execution.result.status.value,
                "error_type": execution.result.error_type.value if execution.result.error_type else None,
                "counts": entity_counts,
                "highlights": highlights,
            }
        )
    return {"tools": results}


def emit_node_progress(state: WorkflowState, event_type: str, **payload: Any) -> None:
    if state.progress_callback is None:
        return
    state.progress_callback(
        {
            "type": event_type,
            "run_id": state.run_id,
            "node": state.current_node.value,
            **payload,
        }
    )


def summarize_tool_result(output: dict[str, Any]) -> dict[str, int]:
    return {
        "assets": len(output.get("assets", [])),
        "endpoints": len(output.get("endpoints", [])),
        "parameters": len(output.get("parameters", [])),
        "observations": len(output.get("observations", [])),
        "findings": len(output.get("findings", [])),
    }


def summarize_security_highlights(output: dict[str, Any]) -> list[str]:
    urls = [str(item.get("url", "")) for item in output.get("endpoints", []) if isinstance(item, dict)]
    findings = [str(item.get("title", "")) for item in output.get("findings", []) if isinstance(item, dict)]
    highlights = []
    if any(any(token in url.lower() for token in ("login", "auth", "student", "teacher")) for url in urls):
        highlights.append("发现登录/身份相关入口")
    if any("upload" in url.lower() for url in urls):
        highlights.append("发现上传相关入口")
    if any("/api/" in url.lower() or "graphql" in url.lower() for url in urls):
        highlights.append("发现 API/GraphQL 攻击面")
    if findings:
        highlights.append(f"产生 {len(findings)} 条发现")
    return highlights


def persist_skip(state: WorkflowState, node_name: str, reason: str) -> dict[str, Any]:
    value = {"skipped": True, "reason": reason}
    state.store.insert_observation(
        run_id=state.run_id,
        source_tool="workflow",
        observation_type=f"{node_name}_skipped",
        value=value,
        confidence=1.0,
    )
    return value


def fetch_endpoint_urls(store: Any, run_id: str) -> list[str]:
    with store.connect() as connection:
        rows = connection.execute(
            """
            SELECT DISTINCT url
            FROM endpoints
            WHERE run_id = ?
            ORDER BY id
            LIMIT 500
            """,
            (run_id,),
        ).fetchall()
    return [str(row["url"]) for row in rows]


def fetch_endpoints(store: Any, run_id: str) -> list[dict[str, Any]]:
    with store.connect() as connection:
        rows = connection.execute(
            """
            SELECT id, method, url
            FROM endpoints
            WHERE run_id = ?
            ORDER BY id
            LIMIT 500
            """,
            (run_id,),
        ).fetchall()
    endpoints = [
        {"endpoint_id": int(row["id"]), "method": str(row["method"]), "url": str(row["url"])}
        for row in rows
    ]
    return enrich_endpoints_with_imported_requests(store, run_id, endpoints)


def fetch_all(store: Any, query: str, params: tuple[Any, ...]) -> list[dict[str, Any]]:
    with store.connect() as connection:
        return [dict(row) for row in connection.execute(query, params).fetchall()]
