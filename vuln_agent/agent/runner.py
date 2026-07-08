from __future__ import annotations

import re
from dataclasses import dataclass, field
from collections.abc import Callable
from pathlib import Path
from typing import Any

from vuln_agent.agent.planner import AgentAction, ConversationPlanner
from vuln_agent.agent.intent_policy import apply_intent_overrides, infer_user_intent_hints
from vuln_agent.analysis.history import compare_runs, find_latest_baseline_run
from vuln_agent.analysis.llm_reasoning import (
    build_llm_safe_context,
    build_tool_catalog,
    compress_tool_execution,
    derive_reasoning_cues,
    persist_llm_finding_hypotheses,
    persist_reflection_finding_hypotheses,
)
from vuln_agent.analysis.research import build_research_context
from vuln_agent.analysis.openapi import extract_openapi_endpoints, load_openapi_document
from vuln_agent.analysis.traffic_import import (
    enrich_endpoints_with_imported_requests,
    load_traffic_requests,
    persist_imported_requests,
)
from vuln_agent.auth import load_auth_profiles
from vuln_agent.config import AppConfig
from vuln_agent.graph import WorkflowOptions, run_workflow
from vuln_agent.memory import MemoryStore
from vuln_agent.reporting import build_report_data, write_json_report, write_markdown_report
from vuln_agent.runs import create_run, load_run
from vuln_agent.safety import RateLimit, RiskPolicy, Scope, Target, build_scope
from vuln_agent.scope_promotion import promote_assets_to_scope
from vuln_agent.tools import ToolCallContext, ToolExecutor, default_registry


AgentProgressCallback = Callable[[dict[str, Any]], None]
RUN_ID_PATTERN = re.compile(r"(?<![0-9a-fA-F])\d{8}-\d{6}-[0-9a-fA-F]{8}(?![0-9a-fA-F])")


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
    session_state: "AgentSessionState | None" = None


@dataclass(frozen=True)
class AgentSessionState:
    run_id: str | None = None
    target: str | None = None
    last_result: dict[str, Any] | None = None
    action_trace: list[dict[str, Any]] = field(default_factory=list)
    authorization_ack: bool = False
    last_user_message: str | None = None


def run_agent_conversation(
    planner: ConversationPlanner,
    user_message: str,
    config: AppConfig,
    max_steps: int = 16,
    progress_callback: AgentProgressCallback | None = None,
    session_state: AgentSessionState | None = None,
) -> AgentConversationResult:
    intent_hints = infer_user_intent_hints(user_message)
    registry = default_registry()
    session_state = session_state or AgentSessionState()
    session_state = recover_session_from_message(user_message, config, session_state)
    notes: list[str] = []
    action_trace: list[dict[str, Any]] = []
    last_run_id: str | None = session_state.run_id
    state: dict[str, Any] = {
        "run_id": session_state.run_id,
        "target": session_state.target,
        "user_intent_hints": intent_hints.to_state(),
        "memory": {},
        "llm_safe_context": {},
        "tool_catalog": build_tool_catalog(registry),
        "reasoning_cues": derive_reasoning_cues({}, intent_hints.to_state()),
        "research_context": build_research_context(
            {},
            intent_hints.to_state(),
            session_state.action_trace[-20:],
            session_state.last_result,
        ),
        "completed_actions": session_state.action_trace[-20:],
        "last_result": session_state.last_result,
        "session": {
            "run_id": session_state.run_id,
            "target": session_state.target,
            "authorization_ack": session_state.authorization_ack,
            "last_user_message": session_state.last_user_message,
        },
        "available_tools": [
            "init_run",
            "import_openapi",
            "import_traffic",
            "promote_assets",
            "run_tool",
            "run_workflow",
            "reflect",
            "generate_report",
            "compare_history",
            "finish",
        ],
    }
    if session_state.run_id:
        try:
            state.update(build_agent_state(config, session_state.run_id, intent_hints.to_state()))
            state["last_result"] = session_state.last_result
            state["completed_actions"] = session_state.action_trace[-20:]
            state["research_context"] = build_research_context(
                state.get("llm_safe_context", {}),
                intent_hints.to_state(),
                state.get("completed_actions", []),
                state.get("last_result"),
            )
            state["session"] = {
                "run_id": session_state.run_id,
                "target": state.get("target") or session_state.target,
                "authorization_ack": session_state.authorization_ack,
                "last_user_message": session_state.last_user_message,
                "source": "message_run_id" if RUN_ID_PATTERN.search(user_message) else "conversation",
            }
        except FileNotFoundError:
            last_run_id = None
            state["run_id"] = None
            state["target"] = session_state.target
            state["session"] = {
                "run_id": None,
                "target": session_state.target,
                "authorization_ack": session_state.authorization_ack,
                "last_user_message": session_state.last_user_message,
            }
            notes.append(f"会话中的 run_id 已不存在，已退回仅保留目标上下文：{session_state.run_id}")
    step_budget = max_steps
    hard_step_limit = max(max_steps * 3, 24)

    step_index = 1
    while step_index <= step_budget:
        emit_research_progress(progress_callback, step_index, state)
        emit_progress(
            progress_callback,
            "thinking",
            step=step_index,
            max_steps=step_budget,
            message=f"第 {step_index} 轮：LLM 正在根据当前证据判断下一步。",
        )
        action = planner.next_action(user_message, state)
        action = AgentAction(
            action=action.action,
            parameters=merge_session_action_parameters(
                apply_intent_overrides(action.parameters, intent_hints),
                session_state,
                intent_hints.to_state(),
            ),
            reasoning=augment_reasoning_with_overrides(action.reasoning, intent_hints),
        )
        action = apply_safety_guardrails(action, state, intent_hints.to_state())
        trace_item = {
            "action": action.action,
            "parameters": redact_action_parameters(action.parameters),
            "reasoning": action.reasoning,
        }
        action_trace.append(trace_item)
        state["completed_actions"] = [*state["completed_actions"], trace_item]
        emit_progress(
            progress_callback,
            "action_selected",
            step=step_index,
            max_steps=step_budget,
            action=action.action,
            reasoning=action.reasoning,
            parameters=redact_action_parameters(action.parameters),
            message=describe_selected_action(action),
        )

        if action.action == "ask_user":
            emit_progress(
                progress_callback,
                "needs_input",
                step=step_index,
                action=action.action,
                message=str(action.parameters.get("message") or "请补充目标和授权信息。"),
            )
            return AgentConversationResult(
                needs_input=True,
                user_message=str(action.parameters.get("message") or "请补充目标和授权信息。"),
                action_trace=action_trace,
                session_state=build_session_state(
                    config,
                    session_state,
                    user_message,
                    last_run_id,
                    state,
                    action_trace,
                ),
            )

        if action_requires_run(action.action) and not (last_run_id or state.get("run_id")):
            last_run_id = auto_initialize_run_for_action(
                action,
                config,
                notes,
                progress_callback=progress_callback,
                step_index=step_index,
            )
            state.update(build_agent_state(config, last_run_id, intent_hints.to_state()))
            state["last_result"] = session_state.last_result
            state["completed_actions"] = [*state["completed_actions"], trace_item]
            state["research_context"] = build_research_context(
                state.get("llm_safe_context", {}),
                intent_hints.to_state(),
                state.get("completed_actions", []),
                state.get("last_result"),
            )

        emit_progress(
            progress_callback,
            "action_started",
            step=step_index,
            max_steps=step_budget,
            action=action.action,
            message=describe_action_start(action),
        )
        if action.action == "init_run":
            last_run_id = execute_init_run(action, config, notes)
        elif action.action == "import_openapi":
            last_run_id = require_run_id(state, last_run_id)
            state["last_result"] = execute_openapi_import(action, config, last_run_id, notes)
        elif action.action == "import_traffic":
            last_run_id = require_run_id(state, last_run_id)
            state["last_result"] = execute_traffic_import(action, config, last_run_id, notes)
        elif action.action == "promote_assets":
            last_run_id = require_run_id(state, last_run_id)
            state["last_result"] = execute_promote_assets(action, config, last_run_id, notes)
        elif action.action == "run_tool":
            last_run_id = require_run_id(state, last_run_id)
            tool_summary = execute_tool_action(
                action,
                config,
                last_run_id,
                notes,
                progress_callback=progress_callback,
                step_index=step_index,
            )
            state["last_result"] = tool_summary
        elif action.action == "run_workflow":
            last_run_id = require_run_id(state, last_run_id)
            execute_workflow_action(
                action,
                config,
                last_run_id,
                notes,
                progress_callback=progress_callback,
            )
        elif action.action == "reflect":
            last_run_id = require_run_id(state, last_run_id)
            execute_reflection_action(planner, user_message, state, config, last_run_id, notes)
        elif action.action == "generate_report":
            last_run_id = require_run_id(state, last_run_id)
            report_markdown, report_json = generate_report_for_run(config, last_run_id)
            emit_progress(
                progress_callback,
                "report_generated",
                step=step_index,
                action=action.action,
                run_id=last_run_id,
                report_markdown=str(report_markdown),
                report_json=str(report_json),
                message="报告已生成。",
            )
            emit_progress(
                progress_callback,
                "action_finished",
                step=step_index,
                max_steps=step_budget,
                action=action.action,
                run_id=last_run_id,
                message="Agent 已根据当前证据生成阶段性结论。",
            )
            return AgentConversationResult(
                run_result=build_agent_result(config, last_run_id, notes),
                action_trace=action_trace,
                session_state=build_session_state(
                    config,
                    session_state,
                    user_message,
                    last_run_id,
                    state,
                    action_trace,
                ),
            )
        elif action.action == "compare_history":
            last_run_id = require_run_id(state, last_run_id)
            execute_history_compare(config, last_run_id, notes)
        elif action.action == "finish":
            if last_run_id is None:
                emit_progress(
                    progress_callback,
                    "needs_input",
                    step=step_index,
                    action=action.action,
                    message=str(action.parameters.get("message") or "还没有可汇总的扫描任务。"),
                )
                return AgentConversationResult(
                    needs_input=True,
                    user_message=str(action.parameters.get("message") or "还没有可汇总的扫描任务。"),
                    action_trace=action_trace,
                    session_state=build_session_state(
                        config,
                        session_state,
                        user_message,
                        last_run_id,
                        state,
                        action_trace,
                    ),
                )
            emit_progress(
                progress_callback,
                "action_finished",
                step=step_index,
                max_steps=step_budget,
                action=action.action,
                run_id=last_run_id,
                message="Agent 已完成本轮任务。",
            )
            return AgentConversationResult(
                run_result=build_agent_result(config, last_run_id, notes),
                action_trace=action_trace,
                session_state=build_session_state(
                    config,
                    session_state,
                    user_message,
                    last_run_id,
                    state,
                    action_trace,
                ),
            )

        if last_run_id is not None:
            state.update(build_agent_state(config, last_run_id, intent_hints.to_state()))
            state["research_context"] = build_research_context(
                state.get("llm_safe_context", {}),
                intent_hints.to_state(),
                state.get("completed_actions", []),
                state.get("last_result"),
            )
        emit_progress(
            progress_callback,
            "action_finished",
            step=step_index,
            max_steps=step_budget,
            action=action.action,
            run_id=last_run_id,
            memory=state.get("memory"),
            message=describe_action_finish(action, last_run_id, state),
        )
        if step_index >= step_budget and should_continue_after_budget(state, action_trace):
            step_budget = min(step_budget + 4, hard_step_limit)
            emit_progress(
                progress_callback,
                "agent_budget_extended",
                step=step_index,
                max_steps=step_budget,
                message="当前证据还没有形成稳定结论，Agent 自动延长本轮推理预算。",
            )
        elif step_index >= step_budget:
            break
        step_index += 1

    if last_run_id is None:
        return AgentConversationResult(
            needs_input=True,
            user_message="LLM 没有在步数限制内创建扫描任务，请重新说明目标和授权情况。",
            action_trace=action_trace,
            session_state=build_session_state(
                config,
                session_state,
                user_message,
                last_run_id,
                state,
                action_trace,
            ),
        )
    report_markdown, report_json = generate_report_for_run(config, last_run_id)
    emit_progress(
        progress_callback,
        "report_generated",
        step=step_budget,
        run_id=last_run_id,
        report_markdown=str(report_markdown),
        report_json=str(report_json),
        message="已达到本轮安全预算，先整理当前证据并生成报告。",
    )
    return AgentConversationResult(
        run_result=build_agent_result(config, last_run_id, notes),
        action_trace=action_trace,
        session_state=build_session_state(
            config,
            session_state,
            user_message,
            last_run_id,
            state,
            action_trace,
        ),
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
    spa_url = clean_parameter(action.parameters.get("spa_url"))
    if spa_url:
        metadata = load_run(record.run_id, config)
        store = MemoryStore(Path(str(metadata["db_path"])))
        store.insert_observation(
            run_id=record.run_id,
            source_tool="agent",
            observation_type="spa_route",
            value={
                "original_url": spa_url,
                "normalized_target": scope.target.normalized,
                "fragment": spa_url.split("#", 1)[1] if "#" in spa_url else "",
            },
            confidence=1.0,
        )
        notes.append(f"SPA hash route preserved for browser crawl: {spa_url}")
    return record.run_id


def action_requires_run(action_name: str) -> bool:
    return action_name in {
        "import_openapi",
        "import_traffic",
        "promote_assets",
        "run_tool",
        "run_workflow",
        "reflect",
        "generate_report",
        "compare_history",
    }


def auto_initialize_run_for_action(
    action: AgentAction,
    config: AppConfig,
    notes: list[str],
    progress_callback: AgentProgressCallback | None = None,
    step_index: int | None = None,
) -> str:
    target = clean_parameter(action.parameters.get("target"))
    if not target and isinstance(action.parameters.get("tool_input"), dict):
        tool_input = action.parameters["tool_input"]
        target = (
            clean_parameter(tool_input.get("url"))
            or clean_parameter(tool_input.get("target"))
            or clean_parameter(tool_input.get("host"))
            or clean_parameter(tool_input.get("domain"))
        )
    if not target:
        raise ValueError("LLM 选择了需要 run 的动作，但没有提供目标。")
    if not bool(action.parameters.get("authorization_ack", False)):
        raise ValueError("LLM 选择了需要 run 的动作，但未确认授权。")
    emit_progress(
        progress_callback,
        "action_started",
        step=step_index,
        action="init_run",
        message=f"当前动作需要扫描上下文，正在先为目标 {target} 初始化 run。",
    )
    run_id = execute_init_run(
        AgentAction(
            "init_run",
            {
                "target": target,
                "authorization_ack": True,
                "spa_url": action.parameters.get("spa_url"),
            },
            "执行器根据当前已授权目标自动建立扫描上下文。",
        ),
        config,
        notes,
    )
    emit_progress(
        progress_callback,
        "action_finished",
        step=step_index,
        action="init_run",
        run_id=run_id,
        message=f"已自动创建 run。run_id={run_id}。",
    )
    notes.append(f"Auto initialized run {run_id} before action {action.action}.")
    return run_id


def execute_openapi_import(
    action: AgentAction,
    config: AppConfig,
    run_id: str,
    notes: list[str],
) -> dict[str, Any]:
    source = clean_parameter(action.parameters.get("openapi_source"))
    if not source:
        notes.append("LLM chose import_openapi but did not provide openapi_source.")
        return {"tool": "import_openapi", "status": "skipped", "message": "openapi_source missing"}
    metadata = load_run(run_id, config)
    store = MemoryStore(Path(str(metadata["db_path"])))
    try:
        imported = import_openapi_for_run(store, run_id, source, str(metadata["target"]))
    except Exception as exc:
        message = f"OpenAPI import failed for {source}: {exc}"
        store.insert_observation(
            run_id=run_id,
            source_tool="agent_openapi_import",
            observation_type="openapi_import_failed",
            value={"source": source, "error": str(exc)},
            confidence=1.0,
        )
        notes.append(message)
        return {"tool": "import_openapi", "status": "error", "message": message}
    notes.append(f"OpenAPI imported: {imported['endpoints']} endpoints, {imported['parameters']} parameters")
    return {
        "tool": "import_openapi",
        "status": "ok",
        "counts": {"endpoints": imported["endpoints"], "parameters": imported["parameters"]},
    }


def execute_traffic_import(
    action: AgentAction,
    config: AppConfig,
    run_id: str,
    notes: list[str],
) -> dict[str, Any]:
    source = clean_parameter(action.parameters.get("traffic_source"))
    if not source:
        notes.append("LLM chose import_traffic but did not provide traffic_source.")
        return {"tool": "import_traffic", "status": "skipped", "message": "traffic_source missing"}
    metadata = load_run(run_id, config)
    store = MemoryStore(Path(str(metadata["db_path"])))
    try:
        requests = load_traffic_requests(Path(source))
        imported = persist_imported_requests(store, run_id, requests)
    except Exception as exc:
        message = f"Traffic import failed for {source}: {exc}"
        store.insert_observation(
            run_id=run_id,
            source_tool="agent_traffic_import",
            observation_type="traffic_import_failed",
            value={"source": source, "error": str(exc)},
            confidence=1.0,
        )
        notes.append(message)
        return {"tool": "import_traffic", "status": "error", "message": message}
    notes.append(
        "Traffic imported: "
        f"{imported['requests']} requests, {imported['endpoints']} endpoints, "
        f"{imported['parameters']} parameters"
    )
    return {
        "tool": "import_traffic",
        "status": "ok",
        "counts": {
            "requests": imported["requests"],
            "endpoints": imported["endpoints"],
            "parameters": imported["parameters"],
        },
    }


def execute_promote_assets(
    action: AgentAction,
    config: AppConfig,
    run_id: str,
    notes: list[str],
) -> dict[str, Any]:
    metadata = load_run(run_id, config)
    store = MemoryStore(Path(str(metadata["db_path"])))
    asset_ids = normalize_int_list(action.parameters.get("asset_ids"))
    hosts = normalize_string_list(action.parameters.get("hosts"))
    result = promote_assets_to_scope(
        store=store,
        run_id=run_id,
        metadata=metadata,
        asset_ids=asset_ids or None,
        hosts=hosts or None,
    )
    notes.append(f"Promoted {result.count} candidate assets into active scope.")
    return {
        "tool": "promote_assets",
        "status": "ok",
        "promoted_hosts": result.promoted_hosts,
        "skipped_hosts": result.skipped_hosts,
        "message": f"已将 {result.count} 个候选资产加入主动测试作用域。",
    }


def execute_workflow_action(
    action: AgentAction,
    config: AppConfig,
    run_id: str,
    notes: list[str],
    progress_callback: AgentProgressCallback | None = None,
) -> None:
    metadata = load_run(run_id, config)
    store = MemoryStore(Path(str(metadata["db_path"])))
    scope = scope_from_metadata(metadata)
    scan_profile = str(action.parameters.get("scan_profile") or "standard").lower()
    external_tools = bool(action.parameters.get("external_tools", False)) or scan_profile == "full"
    nuclei = bool(action.parameters.get("nuclei", False)) or scan_profile == "full"
    approved_active = scan_profile in {"standard", "full"}
    spa_url = clean_parameter(action.parameters.get("spa_url"))
    prefer_browser_crawl = bool(action.parameters.get("prefer_browser_crawl", False))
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
            prefer_browser_crawl=prefer_browser_crawl,
            spa_url=spa_url,
        ),
        resume=True,
        progress_callback=progress_callback,
    )
    if state.error:
        notes.append(f"Workflow entered error recovery: {state.error.get('message')}")


def execute_tool_action(
    action: AgentAction,
    config: AppConfig,
    run_id: str,
    notes: list[str],
    progress_callback: AgentProgressCallback | None = None,
    step_index: int | None = None,
) -> dict[str, Any]:
    tool_name = clean_parameter(action.parameters.get("tool_name"))
    if not tool_name:
        notes.append("LLM chose run_tool but did not provide tool_name.")
        return {"status": "skipped", "message": "tool_name missing"}
    metadata = load_run(run_id, config)
    store = MemoryStore(Path(str(metadata["db_path"])))
    registry = default_registry()
    scope = scope_from_metadata(metadata)
    raw_tool_input = action.parameters.get("tool_input")
    tool_input = raw_tool_input if isinstance(raw_tool_input, dict) else {}
    tool_input.setdefault("url", str(metadata["target"]))
    if tool_name in {"safe_scan", "advanced_vuln_scan", "nuclei"}:
        tool_input.setdefault("endpoint_urls", fetch_endpoint_urls(store, run_id))
    if tool_name in {"nuclei", "ctf_nuclei"}:
        tool_input.setdefault("interactive_mode", True)
    if tool_name == "asset_discovery":
        discovery_config = config.asset_discovery
        tool_input.setdefault("sources", discovery_config.get("sources", []))
        tool_input.setdefault("max_results", discovery_config.get("max_results", 200))
        tool_input.setdefault("oneforall_path", discovery_config.get("oneforall_path", ""))
        tool_input.setdefault("ksubdomain_path", discovery_config.get("ksubdomain_path", ""))
        tool_input.setdefault("ksubdomain", discovery_config.get("ksubdomain", {}))
        tool_input.setdefault("platforms", discovery_config.get("platforms", {}))
    if tool_name == "port_scan":
        port_scan_config = config.data.get("port_scan", {}) if isinstance(config.data.get("port_scan"), dict) else {}
        tool_input.setdefault("ports", port_scan_config.get("default_ports", "web"))
        tool_input.setdefault("masscan_path", port_scan_config.get("masscan_path", ""))
        tool_input.setdefault("nmap_path", port_scan_config.get("nmap_path", ""))
        tool_input.setdefault("masscan_rate", port_scan_config.get("masscan_rate", 1000))
        tool_input.setdefault("timeout_seconds", port_scan_config.get("timeout_seconds", 180))
    if tool_name == "business_logic":
        endpoints = tool_input.get("endpoints")
        if not isinstance(endpoints, list) or not endpoints:
            endpoints = fetch_replay_endpoints(store, run_id)
        tool_input["endpoints"] = enrich_endpoints_with_imported_requests(store, run_id, endpoints)
    context = ToolCallContext(
        run_id=run_id,
        run_dir=Path(str(metadata["run_dir"])),
        scope=scope,
        approved=True,
        auth_profiles=load_auth_profiles(config.auth, config.project_root),
    )
    executor = ToolExecutor(
        registry=registry,
        store=store,
        risk_policy=RiskPolicy(allow_passive=True, allow_active=True, allow_intrusive=False),
    )
    execution = executor.execute(tool_name, tool_input, context)
    summary = compress_tool_execution(tool_name, execution.result.to_parsed_json())
    emit_progress(
        progress_callback,
        "agent_tool_finished",
        step=step_index,
        action=action.action,
        tool=tool_name,
        status=execution.result.status.value,
        error_type=execution.result.error_type.value if execution.result.error_type else None,
        summary=summary,
        message=f"细粒度工具 {tool_name} 执行完成。",
    )
    notes.append(
        f"LLM action run_tool executed {tool_name}: "
        f"{execution.result.status.value} findings={len(execution.result.output.get('findings', []))}"
    )
    return summary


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


def build_agent_state(
    config: AppConfig,
    run_id: str,
    intent_hints: dict[str, Any] | None = None,
) -> dict[str, Any]:
    metadata = load_run(run_id, config)
    store = MemoryStore(Path(str(metadata["db_path"])))
    safe_context = build_llm_safe_context(store, run_id)
    research_context = build_research_context(safe_context, intent_hints or {})
    return {
        "run_id": run_id,
        "target": metadata.get("target"),
        "memory": summarize_run_memory(store, run_id),
        "llm_safe_context": safe_context,
        "research_context": research_context,
        "tool_catalog": build_tool_catalog(default_registry()),
        "reasoning_cues": derive_reasoning_cues(safe_context, intent_hints or {}),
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


def recover_session_from_message(
    user_message: str,
    config: AppConfig,
    previous: AgentSessionState,
) -> AgentSessionState:
    match = RUN_ID_PATTERN.search(user_message)
    if not match:
        return previous
    run_id = match.group(0)
    try:
        metadata = load_run(run_id, config)
    except FileNotFoundError:
        return previous
    target = clean_parameter(metadata.get("target")) or previous.target
    return AgentSessionState(
        run_id=run_id,
        target=target,
        last_result=previous.last_result,
        action_trace=previous.action_trace,
        authorization_ack=True,
        last_user_message=previous.last_user_message,
    )


def build_session_state(
    config: AppConfig,
    previous: AgentSessionState,
    user_message: str,
    run_id: str | None,
    state: dict[str, Any],
    action_trace: list[dict[str, Any]],
) -> AgentSessionState:
    target = clean_parameter(state.get("target")) or previous.target
    action_confirmed_authorization = any(
        isinstance(item.get("parameters"), dict)
        and item["parameters"].get("authorization_ack") is True
        for item in action_trace
    )
    if run_id:
        try:
            metadata = load_run(run_id, config)
            target = clean_parameter(metadata.get("target")) or target
        except FileNotFoundError:
            run_id = previous.run_id
    combined_trace = [*previous.action_trace, *action_trace]
    if len(combined_trace) > 80:
        combined_trace = combined_trace[-80:]
    last_result = state.get("last_result")
    if not isinstance(last_result, dict):
        last_result = previous.last_result
    return AgentSessionState(
        run_id=run_id or previous.run_id,
        target=target,
        last_result=last_result,
        action_trace=combined_trace,
        authorization_ack=(
            previous.authorization_ack
            or bool(infer_user_intent_hints(user_message).authorization_ack)
            or action_confirmed_authorization
        ),
        last_user_message=user_message,
    )


def should_extend_agent_loop(
    state: dict[str, Any],
    action_trace: list[dict[str, Any]],
    step_budget: int,
    hard_step_limit: int,
) -> bool:
    if step_budget >= hard_step_limit:
        return False
    if not action_trace:
        return False
    recent_actions = [str(item.get("action") or "") for item in action_trace[-4:]]
    if "generate_report" in recent_actions or "finish" in recent_actions:
        return False
    memory = state.get("memory") if isinstance(state.get("memory"), dict) else {}
    counts = memory.get("counts") if isinstance(memory.get("counts"), dict) else {}
    endpoints = int(counts.get("endpoints", 0) or 0)
    findings = int(counts.get("findings", 0) or 0)
    tool_runs = int(counts.get("tool_runs", 0) or 0)
    if endpoints == 0 or tool_runs < 3:
        return True
    if findings > 0 and "reflect" not in recent_actions:
        return True
    ran_safe_scan = any(
        isinstance(item.get("parameters"), dict)
        and item["parameters"].get("tool_name") == "safe_scan"
        for item in action_trace
    )
    if findings > 0 and not ran_safe_scan:
        return True
    return False


def should_continue_after_budget(
    state: dict[str, Any],
    action_trace: list[dict[str, Any]],
) -> bool:
    """根据证据增量判断是否值得继续让 LLM 推理。"""
    if not action_trace:
        return False
    research_context = state.get("research_context") if isinstance(state.get("research_context"), dict) else {}
    continuation = research_context.get("continuation") if isinstance(research_context.get("continuation"), dict) else {}
    memory = state.get("memory") if isinstance(state.get("memory"), dict) else {}
    counts = memory.get("counts") if isinstance(memory.get("counts"), dict) else {}
    endpoints = int(counts.get("endpoints", 0) or 0)
    findings = int(counts.get("findings", 0) or 0)
    tool_runs = int(counts.get("tool_runs", 0) or 0)
    recent_actions = [str(item.get("action") or "") for item in action_trace[-5:]]
    recent_tools = [
        str(item.get("parameters", {}).get("tool_name") or "")
        for item in action_trace[-5:]
        if isinstance(item.get("parameters"), dict)
    ]
    if "generate_report" in recent_actions or "finish" in recent_actions:
        return False
    if continuation.get("next_best_action") in {"reflect", "ask_user_or_report"}:
        return False
    if continuation.get("should_continue") is True:
        return True
    if tool_runs < 4 or endpoints == 0:
        return True
    if findings > 0 and "reflect" not in recent_actions:
        return True
    if len(recent_tools) >= 3 and len(set(recent_tools)) == 1:
        return False
    last_result = state.get("last_result") if isinstance(state.get("last_result"), dict) else {}
    if last_result.get("status") in {"error", "skipped"} and recent_actions.count("reflect") == 0:
        return True
    return False


def require_run_id(state: dict[str, Any], last_run_id: str | None) -> str:
    run_id = last_run_id or state.get("run_id")
    if not run_id:
        raise ValueError("LLM 在创建 run 之前调用了后续动作。")
    return str(run_id)


def scope_from_metadata(metadata: dict[str, Any]) -> Scope:
    raw_scope = metadata.get("scope")
    if not isinstance(raw_scope, dict):
        return build_scope(str(metadata["target"]), {})
    raw_target = raw_scope.get("target")
    if not isinstance(raw_target, dict):
        return build_scope(str(metadata["target"]), {})
    return Scope(
        target=Target(
            raw=str(raw_target.get("raw", metadata.get("target", ""))),
            normalized=str(raw_target.get("normalized", metadata.get("target", ""))),
            kind=str(raw_target.get("kind", "domain")),
            host=str(raw_target.get("host", "")),
            scheme=str(raw_target.get("scheme")) if raw_target.get("scheme") is not None else None,
            port=int(raw_target["port"]) if raw_target.get("port") is not None else None,
        ),
        mode=str(raw_scope.get("mode", "broad")),
        candidate_assets_enabled=bool(raw_scope.get("candidate_assets_enabled", True)),
        active_testing_requires_in_scope=bool(raw_scope.get("active_testing_requires_in_scope", True)),
        allowed_domains=tuple(str(item) for item in raw_scope.get("allowed_domains", [])),
        allowed_ips=tuple(str(item) for item in raw_scope.get("allowed_ips", [])),
        allowed_schemes=tuple(str(item) for item in raw_scope.get("allowed_schemes", [])),
        allowed_ports=tuple(int(item) for item in raw_scope.get("allowed_ports", [])),
        max_depth=raw_scope.get("max_depth") if isinstance(raw_scope.get("max_depth"), int) else None,
    )


def apply_safety_guardrails(
    action: AgentAction,
    state: dict[str, Any],
    intent_state: dict[str, Any],
) -> AgentAction:
    """只保留安全边界，不再把业务意图改写成固定扫描流程。"""

    action = enforce_candidate_scope_promotion(action, state, intent_state)
    return enforce_bruteforce_parameter_gate(action, intent_state)


def enforce_bruteforce_parameter_gate(action: AgentAction, intent_state: dict[str, Any]) -> AgentAction:
    if not bool(intent_state.get("brute_force_requested")):
        return action
    missing = missing_bruteforce_parameters(intent_state)
    if not missing:
        return action
    blocked_tools = {
        "nuclei",
        "ctf_nuclei",
        "ctf_dirsearch",
        "dirsearch",
        "site_crawl",
        "playwright_crawl",
        "llm_payload_probe",
        "business_logic",
    }
    tool_name = clean_parameter(action.parameters.get("tool_name"))
    if action.action in {"run_tool", "run_workflow"} and (action.action == "run_workflow" or tool_name in blocked_tools):
        target = clean_parameter(action.parameters.get("target")) or clean_parameter(intent_state.get("normalized_target"))
        return AgentAction(
            "ask_user",
            {
                "message": (
                    f"弱口令测试还缺少必要参数：{'、'.join(missing)}。"
                    f"请补充 {target or '当前目标'} 的登录入口，或明确允许我先自动发现登录入口；"
                    "同时提供用户名/密码列表，或明确允许使用内置弱口令字典，并说明低速率限制和账号锁定风险要求。"
                )
            },
            "弱口令爆破属于高影响主动测试，当前参数不完整，已拦截工具调用并改为补充信息确认。",
        )
    return action


def enforce_candidate_scope_promotion(
    action: AgentAction,
    state: dict[str, Any],
    intent_state: dict[str, Any],
) -> AgentAction:
    if not bool(intent_state.get("candidate_scope_confirmed")):
        return action
    if action.action == "promote_assets":
        return action
    if candidate_scope_promotion_already_ran(state):
        return action
    safe_context = state.get("llm_safe_context") if isinstance(state.get("llm_safe_context"), dict) else {}
    asset_hints = safe_context.get("asset_hints") if isinstance(safe_context.get("asset_hints"), dict) else {}
    candidate_assets = asset_hints.get("candidate_assets") if isinstance(asset_hints.get("candidate_assets"), list) else []
    hosts = [
        str(item.get("host") or "")
        for item in candidate_assets
        if isinstance(item, dict) and item.get("host")
    ]
    if not hosts:
        return action
    return AgentAction(
        "promote_assets",
        {"hosts": hosts, "allow_unsafe_methods": False},
        "用户已确认候选资产授权并要求加入测试；先将候选资产提升为 in_scope 并同步扩展 run 作用域，再继续主动测试。",
    )


def candidate_scope_promotion_already_ran(state: dict[str, Any]) -> bool:
    completed_actions = state.get("completed_actions") if isinstance(state.get("completed_actions"), list) else []
    if any(isinstance(item, dict) and item.get("action") == "promote_assets" for item in completed_actions):
        return True
    last_result = state.get("last_result") if isinstance(state.get("last_result"), dict) else {}
    return last_result.get("tool") == "promote_assets"


def asset_discovery_already_ran(state: dict[str, Any]) -> bool:
    safe_context = state.get("llm_safe_context") if isinstance(state.get("llm_safe_context"), dict) else {}
    recent_tools = safe_context.get("recent_tool_results") if isinstance(safe_context.get("recent_tool_results"), list) else []
    if any(isinstance(item, dict) and item.get("tool") == "asset_discovery" for item in recent_tools):
        return True
    completed_actions = state.get("completed_actions") if isinstance(state.get("completed_actions"), list) else []
    return any(
        isinstance(item, dict)
        and isinstance(item.get("parameters"), dict)
        and item["parameters"].get("tool_name") == "asset_discovery"
        for item in completed_actions
    )


def missing_bruteforce_parameters(intent_state: dict[str, Any]) -> list[str]:
    missing = []
    if not intent_state.get("brute_force_authorized"):
        missing.append("明确的弱口令爆破授权")
    if not (intent_state.get("brute_force_allows_login_discovery") or intent_state.get("brute_force_login_endpoint")):
        missing.append("登录入口或允许自动发现登录入口")
    if not (intent_state.get("brute_force_has_credentials") or intent_state.get("brute_force_allows_builtin_wordlist")):
        missing.append("用户名/密码列表或内置弱口令字典许可")
    if not intent_state.get("brute_force_rate_confirmed"):
        missing.append("低速率和账号锁定风险约束")
    return missing


def normalize_int_list(value: Any) -> list[int]:
    items = value if isinstance(value, list) else []
    result = []
    for item in items:
        text = str(item).strip()
        if text.isdigit():
            result.append(int(text))
    return result


def normalize_string_list(value: Any) -> list[str]:
    items = value if isinstance(value, list) else []
    result = []
    for item in items:
        text = str(item).strip()
        if text:
            result.append(text)
    return result


def clean_parameter(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    if not text or text.lower() in {"null", "none", "-"}:
        return None
    return text


def merge_session_action_parameters(
    parameters: dict[str, Any],
    session_state: AgentSessionState,
    intent_state: dict[str, Any],
) -> dict[str, Any]:
    merged = dict(parameters)
    target = clean_parameter(intent_state.get("normalized_target")) or session_state.target
    current_authorized = bool(intent_state.get("authorization_ack", False))
    if merged.get("authorization_ack") is not True and (session_state.authorization_ack or current_authorized):
        merged["authorization_ack"] = True
    if merged.get("target") in {None, "", "null", "None"} and target:
        merged["target"] = target
    if str(merged.get("tool_name") or "") == "asset_discovery":
        raw_tool_input = merged.get("tool_input")
        tool_input = dict(raw_tool_input) if isinstance(raw_tool_input, dict) else {}
        if not any(clean_parameter(tool_input.get(key)) for key in ("domain", "host", "url", "target")) and target:
            tool_input["target"] = target
        merged["tool_input"] = tool_input
    if str(merged.get("tool_name") or "") == "llm_payload_probe":
        raw_tool_input = merged.get("tool_input")
        tool_input = dict(raw_tool_input) if isinstance(raw_tool_input, dict) else {}
        probes = tool_input.get("probes")
        if isinstance(probes, list):
            normalized_probes = []
            for probe in probes:
                if isinstance(probe, dict):
                    item = dict(probe)
                    if not clean_parameter(item.get("url")) and target:
                        item["url"] = target
                    normalized_probes.append(item)
            tool_input["probes"] = normalized_probes
        elif target and clean_parameter(tool_input.get("payload")):
            tool_input["probes"] = [
                {
                    "url": target,
                    "method": tool_input.get("method", "GET"),
                    "parameter": tool_input.get("parameter"),
                    "payload": tool_input.get("payload"),
                    "vulnerability_type": tool_input.get("vulnerability_type", "generic"),
                    "expected_observation": tool_input.get("expected_observation", ""),
                }
            ]
        merged["tool_input"] = tool_input
    return merged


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


def fetch_replay_endpoints(store: MemoryStore, run_id: str) -> list[dict[str, Any]]:
    return [
        {
            "id": row["id"],
            "method": row["method"],
            "url": row["url"],
            "source": row["source"],
        }
        for row in fetch_all(
            store,
            """
            SELECT id, method, url, source
            FROM endpoints
            WHERE run_id = ?
            ORDER BY
                CASE
                    WHEN method IN ('GET', 'HEAD', 'OPTIONS') THEN 0
                    ELSE 1
                END,
                CASE
                    WHEN lower(url) LIKE '%api%' THEN 0
                    WHEN lower(url) LIKE '%student%' THEN 1
                    WHEN lower(url) LIKE '%teacher%' THEN 2
                    WHEN lower(url) LIKE '%login%' THEN 3
                    ELSE 4
                END,
                id
            LIMIT 100
            """,
            (run_id,),
        )
    ]


def emit_progress(
    callback: AgentProgressCallback | None,
    event_type: str,
    **payload: Any,
) -> None:
    if callback is None:
        return
    callback({"type": event_type, **payload})


def emit_research_progress(
    callback: AgentProgressCallback | None,
    step_index: int,
    state: dict[str, Any],
) -> None:
    research_context = state.get("research_context")
    if not isinstance(research_context, dict):
        return
    hypotheses = research_context.get("hypotheses") if isinstance(research_context.get("hypotheses"), list) else []
    continuation = research_context.get("continuation") if isinstance(research_context.get("continuation"), dict) else {}
    top_hypothesis = next((item for item in hypotheses if isinstance(item, dict) and item.get("status") == "open"), None)
    emit_progress(
        callback,
        "research_state",
        step=step_index,
        focus=research_context.get("focus"),
        open_hypothesis_count=research_context.get("open_hypothesis_count"),
        top_hypothesis=top_hypothesis,
        continuation=continuation,
    )


def describe_selected_action(action: AgentAction) -> str:
    action_names = {
        "ask_user": "LLM 判断还需要用户补充信息。",
        "init_run": "LLM 决定先创建扫描任务。",
        "import_openapi": "LLM 决定导入 OpenAPI/Swagger 文档。",
        "import_traffic": "LLM 决定导入抓包或原始请求。",
        "promote_assets": "LLM 决定将已确认授权的候选资产加入主动测试作用域。",
        "run_tool": f"LLM 决定调用细粒度工具 {clean_parameter(action.parameters.get('tool_name')) or '-'}。",
        "run_workflow": "LLM 决定运行多阶段扫描工作流。",
        "reflect": "LLM 决定先反思已有证据并调整策略。",
        "generate_report": "LLM 决定生成报告。",
        "compare_history": "LLM 决定对比历史扫描结果。",
        "finish": "LLM 判断任务可以收尾。",
    }
    return action_names.get(action.action, f"LLM 决定执行 {action.action}。")


def describe_action_start(action: AgentAction) -> str:
    if action.action == "init_run":
        target = clean_parameter(action.parameters.get("target")) or "-"
        return f"正在为目标 {target} 初始化 run。"
    if action.action == "run_workflow":
        profile = action.parameters.get("scan_profile") or "standard"
        external = bool(action.parameters.get("external_tools", False)) or str(profile).lower() == "full"
        nuclei = bool(action.parameters.get("nuclei", False)) or str(profile).lower() == "full"
        browser = bool(action.parameters.get("prefer_browser_crawl", False))
        return f"正在运行 {profile} 工作流，external_tools={external}, nuclei={nuclei}, browser_crawl={browser}。"
    if action.action == "run_tool":
        tool = clean_parameter(action.parameters.get("tool_name")) or "-"
        return f"正在调用工具 {tool}。"
    if action.action == "promote_assets":
        hosts = action.parameters.get("hosts") if isinstance(action.parameters.get("hosts"), list) else []
        return f"正在将 {len(hosts)} 个候选资产加入主动测试作用域。"
    if action.action == "reflect":
        return "正在让 LLM 基于工具结果生成假设和下一步策略。"
    if action.action == "generate_report":
        return "正在整理 observations/findings 并生成报告。"
    return f"正在执行动作 {action.action}。"


def describe_action_finish(
    action: AgentAction,
    run_id: str | None,
    state: dict[str, Any],
) -> str:
    memory = state.get("memory")
    counts = memory.get("counts", {}) if isinstance(memory, dict) else {}
    if counts:
        return (
            f"动作 {action.action} 完成。run_id={run_id or '-'}；"
            f"assets={counts.get('assets', 0)}, endpoints={counts.get('endpoints', 0)}, "
            f"findings={counts.get('findings', 0)}, tool_runs={counts.get('tool_runs', 0)}。"
        )
    return f"动作 {action.action} 完成。run_id={run_id or '-'}。"


def augment_reasoning_with_overrides(reasoning: str, hints: Any) -> str:
    text = reasoning.strip()
    if not text:
        if hints.wants_vulnerability_hunt and not hints.wants_lightweight_scan:
            return "用户目标是漏洞挖掘，本轮将根据已有证据选择最合适的下一步验证动作。"
        return "根据当前证据选择下一步动作。"
    if looks_mostly_ascii(text):
        return translate_common_reasoning(text)
    return text


def looks_mostly_ascii(value: str) -> bool:
    if not value:
        return False
    ascii_count = sum(1 for char in value if ord(char) < 128 and char.isalpha())
    chinese_count = sum(1 for char in value if "\u4e00" <= char <= "\u9fff")
    return ascii_count > chinese_count * 2 and ascii_count > 10


def translate_common_reasoning(value: str) -> str:
    lowered = value.lower()
    if "web_probe" in lowered or "http status" in lowered or "headers" in lowered:
        return "需要先获取目标的 HTTP 状态、标题、响应头和服务指纹，作为后续漏洞验证的基础证据。"
    if "site_crawl" in lowered or "extract links" in lowered or "forms" in lowered:
        return "目标已确认可访问，下一步应通过静态爬取提取链接、表单、脚本和参数，扩大攻击面。"
    if "playwright" in lowered or "headless" in lowered or "dynamic" in lowered:
        return "静态爬取可能遗漏动态渲染内容，尝试浏览器爬取以发现前端路由、接口调用和隐藏入口。"
    if "swagger" in lowered or "openapi" in lowered:
        return "检查是否暴露 Swagger/OpenAPI 文档，以便发现接口结构和可测试参数。"
    if "robots" in lowered:
        return "浏览器爬取受限或攻击面不足，改为读取 robots.txt 寻找隐藏路径和爬虫禁止目录。"
    if "sitemap" in lowered:
        return "继续读取 sitemap.xml，补充公开页面和路径清单。"
    if "katana" in lowered:
        return "现有端点仍不足，使用外部爬虫扩展页面和接口攻击面。"
    if "safe_scan" in lowered:
        return "攻击面已经建立，先执行低风险配置检查，验证常见暴露和安全头问题。"
    if "advanced_vuln" in lowered or "ssrf" in lowered or "cors" in lowered:
        return "已有端点和参数线索，进入低风险漏洞验证，覆盖 SSRF、CORS、上传、JWT、GraphQL 等方向。"
    if "nuclei" in lowered:
        return "尝试使用 nuclei 对少量高价值目标进行模板验证；若运行过慢，应降级为精确模板或报告限制。"
    if "dirsearch" in lowered or "directory" in lowered:
        return "常规扫描结果有限，改用目录探测寻找隐藏路径、管理入口、备份文件或框架特征文件。"
    if "report" in lowered or "finish" in lowered:
        return "当前证据已足够形成阶段性结论，生成报告并给出后续深入方向。"
    return "模型返回了英文理由，已按当前上下文转为保守中文说明：根据已有证据选择下一步验证动作。"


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
