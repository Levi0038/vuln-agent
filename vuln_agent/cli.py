from __future__ import annotations

import json
from pathlib import Path
from typing import Annotated, Any

import typer
from rich.console import Console
from rich.panel import Panel
from rich.prompt import Prompt
from rich.table import Table
from rich.text import Text

from vuln_agent import __version__
from vuln_agent.agent import (
    AgentConversationResult,
    AgentRunResult,
    AgentSessionState,
    ConversationPlanner,
    run_agent_conversation,
)
from vuln_agent.analysis.attack_surface import build_attack_surface, compact_surface_for_table, persist_attack_surface
from vuln_agent.analysis.history import compare_runs, find_latest_baseline_run
from vuln_agent.analysis.openapi import extract_openapi_endpoints, load_openapi_document
from vuln_agent.analysis.template_selector import select_nuclei_templates
from vuln_agent.analysis.traffic_import import (
    enrich_endpoints_with_imported_requests,
    load_traffic_requests,
    persist_imported_requests,
)
from vuln_agent.auth import AuthProfile, load_auth_profiles
from vuln_agent.config import load_config
from vuln_agent.graph import WorkflowOptions, run_workflow
from vuln_agent.llm import LLMConfigError, check_llm_connection
from vuln_agent.llm.client import api_key_display_value
from vuln_agent.memory import MemoryStore
from vuln_agent.reporting import build_report_data, write_json_report, write_markdown_report
from vuln_agent.runs import create_run, load_run
from vuln_agent.safety import RateLimit, RiskPolicy, ScopeError, build_scope
from vuln_agent.safety.scope import Scope, Target
from vuln_agent.scope_promotion import promote_assets_to_scope
from vuln_agent.tools import ToolCallContext, ToolExecutor, default_registry


app = typer.Typer(
    name="vuln-agent",
    help="Command-line vulnerability discovery agent for authorized testing.",
    no_args_is_help=True,
)
console = Console()


def version_callback(value: bool) -> None:
    if value:
        console.print(f"vuln-agent {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: Annotated[
        bool,
        typer.Option("--version", callback=version_callback, is_eager=True, help="Show version."),
    ] = False,
) -> None:
    _ = version


@app.command("agent")
def agent_chat(
    message: Annotated[
        str | None,
        typer.Argument(help="Natural-language task. Omit it to start an interactive session."),
    ] = None,
    config: Annotated[
        Path | None,
        typer.Option("--config", "-c", help="Path to config.yaml."),
    ] = None,
) -> None:
    """Start the LLM-driven conversational vulnerability agent."""

    try:
        app_config = load_config(config)
        planner = create_conversation_planner(app_config.llm)
    except (ValueError, LLMConfigError) as exc:
        console.print(f"[red]{exc}[/red]")
        console.print("请先在 .env/config.yaml 中配置可用的 LLM API。")
        raise typer.Exit(code=2) from exc

    if message:
        handle_agent_message(planner, message, app_config)
        return

    console.print("[bold]vuln-agent 对话模式已启动。[/bold]")
    console.print("请用自然语言描述目标和授权情况；输入 exit 或 quit 退出。")
    session_state = AgentSessionState()
    while True:
        user_message = Prompt.ask("[bold cyan]你[/bold cyan]").strip()
        if user_message.lower() in {"exit", "quit", "q", "退出"}:
            console.print("已退出。")
            return
        if not user_message:
            continue
        session_state = handle_agent_message(
            planner,
            user_message,
            app_config,
            session_state=session_state,
        )


def create_conversation_planner(llm_config: dict[str, object]) -> ConversationPlanner:
    return ConversationPlanner(llm_config)


def handle_agent_message(
    planner: ConversationPlanner,
    message: str,
    app_config: object,
    session_state: AgentSessionState | None = None,
) -> AgentSessionState:
    try:
        console.rule("[bold cyan]Agent Progress[/bold cyan]")
        result = run_agent_conversation(
            planner,
            message,
            app_config,
            progress_callback=print_agent_progress,
            session_state=session_state,
        )
    except (ValueError, LLMConfigError) as exc:
        console.print(f"[red]Agent 无法生成或执行下一步动作：{exc}[/red]")
        return session_state or AgentSessionState()
    next_session = result.session_state or session_state or AgentSessionState()
    if result.needs_input:
        console.print(f"[yellow]{result.user_message or '请补充任务信息。'}[/yellow]")
        return next_session
    if result.run_result is None:
        console.print("[red]Agent 没有产出可用结果。[/red]")
        return next_session
    print_agent_summary(result.run_result)
    return next_session


def print_agent_trace(result: AgentConversationResult) -> None:
    if not result.action_trace:
        return
    table = Table(title="LLM Action Trace")
    table.add_column("Step")
    table.add_column("Action")
    table.add_column("Reasoning")
    for index, item in enumerate(result.action_trace, start=1):
        table.add_row(str(index), str(item.get("action")), str(item.get("reasoning") or "-"))
    console.print(table)


def print_agent_summary(result: AgentRunResult) -> None:
    report_data = load_agent_report_data(result)
    console.rule("[bold green]Agent Summary[/bold green]")
    if not report_data:
        console.print(
            f"本轮扫描已完成，run_id={result.run_id}，发现 {result.findings} 条结果；"
            f"报告已保存到 {result.report_markdown}。"
        )
        return

    assets = report_data.get("assets", {})
    endpoints = report_data.get("endpoints", {})
    findings = report_data.get("findings", {})
    failures = report_data.get("failures_and_limitations", {})
    observations = report_data.get("observations", [])
    finding_items = findings.get("items", []) if isinstance(findings.get("items"), list) else []
    severity = findings.get("by_severity", {}) if isinstance(findings.get("by_severity"), dict) else {}

    console.print(
        f"我已经完成这一轮证据驱动测试：识别到 [bold]{assets.get('total', 0)}[/bold] 个资产、"
        f"[bold]{endpoints.get('total', 0)}[/bold] 个端点，记录 [bold]{findings.get('total', 0)}[/bold] 条发现。"
    )
    by_scope = assets.get("by_scope", {}) if isinstance(assets.get("by_scope"), dict) else {}
    candidate_count = int(by_scope.get("candidate", 0) or 0)
    if candidate_count:
        console.print(f"[cyan]其中 {candidate_count} 个是候选资产，建议筛选后再进行主动测试。[/cyan]")
        candidate_lines = build_candidate_asset_lines(assets)
        for line in candidate_lines[:5]:
            console.print(f"[dim]- {line}[/dim]")
    console.print(f"严重度分布：{json.dumps(severity, ensure_ascii=False)}")

    if finding_items:
        table = Table(title="主要发现")
        table.add_column("Severity")
        table.add_column("Title")
        table.add_column("URL")
        table.add_column("Status")
        for item in finding_items[:8]:
            table.add_row(
                str(item.get("severity") or "-"),
                str(item.get("title") or "-"),
                compact_url(str(item.get("url") or "-"), 80),
                str(item.get("status") or "-"),
            )
        console.print(table)
        evidence_lines = build_finding_evidence_lines(finding_items)
        if evidence_lines:
            console.print("[cyan]关键证据：[/cyan]")
            for line in evidence_lines[:5]:
                console.print(f"- {line}")
    probe_lines = build_payload_probe_lines(observations)
    if probe_lines:
        console.print("[cyan]Payload 复核结果：[/cyan]")
        for line in probe_lines[:6]:
            console.print(f"- {line}")
    if not finding_items and not probe_lines:
        console.print("本轮没有记录明确 finding，但这不代表目标没有漏洞，只代表当前证据不足。")

    limitation_items = failures.get("limitations", []) if isinstance(failures, dict) else []
    failed_tools = failures.get("failed_tools", []) if isinstance(failures, dict) else []
    running_tools = failures.get("running_tools", []) if isinstance(failures, dict) else []
    if failed_tools or limitation_items or running_tools:
        console.print("[yellow]限制与失败：[/yellow]")
        for item in failed_tools[:5]:
            reason = item.get("message") or item.get("error_type") or item.get("status")
            console.print(
                f"- 工具 {item.get('tool_name')} 未完成，原因：{reason}"
            )
        for item in running_tools[:3]:
            console.print(f"- 工具 {item.get('tool_name')} 仍处于 running 状态，可能仍在执行或上次会话中断。")
        for item in limitation_items[:5]:
            console.print(f"- {item}")

    next_steps = build_next_step_suggestions(report_data, observations)
    if next_steps:
        console.print("[cyan]还可以继续深入的方向：[/cyan]")
        for index, item in enumerate(next_steps, start=1):
            console.print(f"{index}. {item}")
    quick_replies = build_quick_replies(report_data)
    if quick_replies:
        console.print("[cyan]你可以直接回复：[/cyan]")
        for item in quick_replies:
            console.print(f"- {item}")

    console.print(f"[dim]run_id: {result.run_id}[/dim]")
    console.print(f"[dim]详细报告: {result.report_markdown}[/dim]")
    console.print(f"[dim]结构化数据: {result.report_json}[/dim]")


def load_agent_report_data(result: AgentRunResult) -> dict[str, Any] | None:
    if not result.report_json or not Path(result.report_json).is_file():
        return None
    try:
        return json.loads(Path(result.report_json).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def compact_url(value: str, max_length: int) -> str:
    if len(value) <= max_length:
        return value
    return value[: max_length - 3] + "..."


def compact_reasoning_for_progress(value: str, max_length: int = 34) -> str:
    text = " ".join(str(value or "").split())
    key_phrases = (
        "需要先获取目标的 HTTP 状态",
        "通过静态爬取提取链接",
        "尝试浏览器爬取",
        "检查是否暴露 Swagger/OpenAPI 文档",
        "读取 robots.txt",
        "读取 sitemap.xml",
        "执行低风险配置检查",
        "进入低风险漏洞验证",
        "使用 nuclei 对少量高价值目标进行模板验证",
        "生成报告",
    )
    for phrase in key_phrases:
        if phrase in text:
            return phrase
    if len(text) <= max_length:
        return text
    return text[: max_length - 1] + "…"


def build_finding_evidence_lines(finding_items: list[Any]) -> list[str]:
    lines = []
    for item in finding_items:
        if not isinstance(item, dict):
            continue
        evidence = item.get("evidence") if isinstance(item.get("evidence"), dict) else {}
        pieces = []
        if evidence.get("parameter"):
            pieces.append(f"参数 {evidence['parameter']}")
        if evidence.get("payload"):
            pieces.append(f"payload `{compact_url(str(evidence['payload']), 50)}`")
        if evidence.get("marker"):
            pieces.append(f"marker `{evidence['marker']}`")
        if evidence.get("reflection_context"):
            pieces.append(f"反射上下文 {evidence['reflection_context']}")
        if evidence.get("payload_reflected_raw") is True:
            pieces.append("原样反射")
        if evidence.get("payload_reflected_after_html_decode") is True:
            pieces.append("HTML 解码后可见")
        if evidence.get("response_excerpt"):
            pieces.append(f"片段 `{compact_url(str(evidence['response_excerpt']).replace(chr(10), ' '), 90)}`")
        if pieces:
            lines.append(f"{item.get('title')}: " + "；".join(pieces))
    return lines


def build_candidate_asset_lines(assets: dict[str, Any]) -> list[str]:
    items = assets.get("items", []) if isinstance(assets.get("items"), list) else []
    lines = []
    for item in items:
        if not isinstance(item, dict) or item.get("scope_status") != "candidate":
            continue
        host = item.get("host") or item.get("ip") or "-"
        source = item.get("source") or "-"
        ip = f" ip={item.get('ip')}" if item.get("ip") else ""
        lines.append(f"候选资产 {host}{ip}，来源 {source}，需要确认授权范围后再主动测试")
    return lines


def build_payload_probe_lines(observations: list[Any]) -> list[str]:
    lines = []
    for item in observations:
        if not isinstance(item, dict) or item.get("type") != "llm_payload_probe_result":
            continue
        value = item.get("value") if isinstance(item.get("value"), dict) else {}
        lines.append(format_payload_probe_result(value))
    return lines


def format_payload_probe_result(value: dict[str, Any]) -> str:
    payload = compact_url(str(value.get("payload") or "-"), 60)
    parameter = value.get("parameter") or "-"
    status = value.get("finding_status") or "-"
    reflected = describe_reflection_result(value)
    context = value.get("reflection_context") or "-"
    code_pair = f"{value.get('baseline_status', '-')}/{value.get('test_status', '-')}"
    url = compact_url(str(value.get("url") or "-"), 100)
    summary = value.get("summary") or ""
    excerpt = compact_url(" ".join(str(value.get("response_excerpt") or "").split()), 100)
    pieces = [
        f"参数 {parameter}",
        f"payload `{payload}`",
        f"请求 {url}",
        f"HTTP {code_pair}",
        f"结果 {status}/{reflected}",
        f"上下文 {context}",
    ]
    if excerpt:
        pieces.append(f"片段 `{excerpt}`")
    if summary:
        pieces.append(str(summary))
    return "；".join(pieces)


def describe_reflection_result(value: dict[str, Any]) -> str:
    if value.get("payload_reflected_raw"):
        return "原样反射"
    if value.get("payload_reflected_after_html_decode"):
        return "HTML 解码后可见"
    if value.get("status_changed"):
        return "未直接反射但响应有差异"
    return "未见原样反射"


def print_payload_probe_progress(summary: dict[str, Any]) -> None:
    results = summary.get("payload_probe_results")
    errors = summary.get("payload_probe_errors")
    has_results = isinstance(results, list) and bool(results)
    has_errors = isinstance(errors, list) and bool(errors)
    if not has_results and not has_errors:
        return
    console.print("      [bold cyan]Payload 复核过程[/bold cyan]")
    if isinstance(results, list):
        for index, item in enumerate(results[:5], start=1):
            if not isinstance(item, dict):
                continue
            console.print(f"      [bold]{index}. 参数[/bold] {item.get('parameter') or '-'}")
            console.print(f"         [dim]URL[/dim] {compact_url(str(item.get('url') or '-'), 120)}")
            console.print(f"         [dim]Payload[/dim] {compact_url(str(item.get('payload') or '-'), 90)}")
            console.print(
                "         "
                f"[dim]HTTP[/dim] {item.get('baseline_status', '-')}/{item.get('test_status', '-')}；"
                f"[dim]结果[/dim] {item.get('finding_status') or '-'}，{describe_reflection_result(item)}；"
                f"[dim]上下文[/dim] {item.get('reflection_context') or '-'}"
            )
            excerpt = " ".join(str(item.get("response_excerpt") or "").split())
            if excerpt:
                console.print(f"         [dim]响应片段[/dim] {compact_url(excerpt, 140)}")
            if item.get("summary"):
                console.print(f"         [cyan]结论[/cyan] {item.get('summary')}")
    if isinstance(errors, list):
        for item in errors[:3]:
            if not isinstance(item, dict):
                continue
            console.print(
                "      [yellow]未完成[/yellow] "
                f"参数 {item.get('parameter') or '-'}，"
                f"URL {compact_url(str(item.get('url') or '-'), 100)}，"
                f"原因：{item.get('error') or '-'}"
            )


def build_next_step_suggestions(
    report_data: dict[str, Any],
    observations: list[Any],
) -> list[str]:
    _ = observations
    return build_llm_insight_suggestions(report_data)


def build_llm_insight_suggestions(report_data: dict[str, Any]) -> list[str]:
    insights = report_data.get("agent_insights")
    if not isinstance(insights, dict) or insights.get("source") != "llm_reflection":
        return []
    suggestions = []
    next_steps = insights.get("next_steps") if isinstance(insights.get("next_steps"), list) else []
    hypotheses = insights.get("hypotheses") if isinstance(insights.get("hypotheses"), list) else []
    adjustments = (
        insights.get("false_positive_adjustments")
        if isinstance(insights.get("false_positive_adjustments"), list)
        else []
    )
    for item in next_steps:
        text = normalize_summary_line(item)
        if text:
            suggestions.append(text)
    for item in hypotheses:
        text = normalize_summary_line(item)
        if text:
            suggestions.append(f"围绕假设继续验证：{text}")
    for item in adjustments:
        text = normalize_summary_line(item)
        if text:
            suggestions.append(f"误报规避：{text}")
    return dedupe_summary_lines(suggestions)[:6]


def normalize_summary_line(value: Any) -> str:
    text = " ".join(str(value or "").split())
    if not text or is_internal_reflection_failure(text):
        return ""
    return compact_url(text, 160)


def is_internal_reflection_failure(text: str) -> bool:
    lowered = text.lower()
    return any(
        marker in lowered
        for marker in (
            "llm reflection output was not valid json",
            "llm reflection returned a non-object value",
            "continue with stored findings and conservative validation",
            "continue conservatively",
            "raw_output_preview",
        )
    )


def dedupe_summary_lines(values: list[str]) -> list[str]:
    result = []
    seen = set()
    for value in values:
        if value in seen:
            continue
        seen.add(value)
        result.append(value)
    return result


def build_quick_replies(report_data: dict[str, Any]) -> list[str]:
    insights = report_data.get("agent_insights")
    if not isinstance(insights, dict) or insights.get("source") != "llm_reflection":
        return []
    replies = insights.get("quick_replies")
    if not isinstance(replies, list):
        return []
    return dedupe_summary_lines(
        [compact_url(text, 60) for item in replies if (text := normalize_summary_line(item))]
    )[:4]


def build_insight_quick_replies(report_data: dict[str, Any]) -> list[str]:
    return build_quick_replies(report_data)


def print_agent_progress(event: dict[str, Any]) -> None:
    event_type = str(event.get("type") or "")
    message = str(event.get("message") or "")
    step = event.get("step")
    prefix = f"[dim][{step}][/dim] " if step else ""

    if event_type == "thinking":
        console.print(f"[dim]{prefix}思考 {message}[/dim]")
        return

    if event_type == "research_state":
        focus = event.get("focus")
        focus_text = "、".join(str(item) for item in focus) if isinstance(focus, list) else str(focus or "-")
        top = event.get("top_hypothesis") if isinstance(event.get("top_hypothesis"), dict) else {}
        continuation = event.get("continuation") if isinstance(event.get("continuation"), dict) else {}
        title = str(top.get("title") or "等待建立研究假设")
        reason = str(continuation.get("reason") or "")
        console.print(
            f"[dim]{prefix}研究 焦点={focus_text}；开放假设={event.get('open_hypothesis_count', 0)}；当前假设：{title}[/dim]"
        )
        if reason:
            console.print(f"[dim]      继续依据：{compact_url(reason, 100)}[/dim]")
        return

    if event_type == "action_selected":
        action = str(event.get("action") or "-")
        reasoning = str(event.get("reasoning") or "-")
        console.print(f"[bold white]{prefix}判断 {compact_reasoning_for_progress(reasoning)}[/bold white]")
        decision = Text()
        decision.append(f"{message}\n", style="bold cyan")
        decision.append("action: ", style="bold")
        decision.append(f"{action}\n", style="magenta")
        decision.append("reason: ", style="bold")
        decision.append(reasoning, style="bold white")
        console.print(
            Panel(
                decision,
                title=f"[{step}] LLM 决策" if step else "LLM 决策",
                border_style="cyan",
                padding=(0, 1),
            )
        )
        return

    if event_type == "action_started":
        console.print(f"[dim]{prefix}执行 {message}[/dim]")
        return

    if event_type == "agent_budget_extended":
        console.print(f"{prefix}[cyan]继续[/cyan] {message}")
        return

    if event_type == "workflow_node_started":
        node = str(event.get("node") or "-")
        console.print(f"[dim]      工作流 开始 {node}[/dim]")
        return

    if event_type == "workflow_node_finished":
        node = str(event.get("node") or "-")
        output = event.get("output")
        suffix = ""
        if isinstance(output, dict) and output:
            suffix = " " + json.dumps(output, ensure_ascii=False)
        console.print(f"[dim]      工作流 完成 {node}{suffix}[/dim]")
        return

    if event_type == "workflow_tool_started":
        node = str(event.get("node") or "-")
        tool = str(event.get("tool") or "-")
        console.print(f"[dim]        工具 {node} -> {tool} 开始[/dim]")
        return

    if event_type == "workflow_tool_finished":
        node = str(event.get("node") or "-")
        tool = str(event.get("tool") or "-")
        status = str(event.get("status") or "-")
        counts = event.get("counts")
        suffix = ""
        if isinstance(counts, dict):
            suffix = (
                f" endpoints={counts.get('endpoints', 0)}"
                f" params={counts.get('parameters', 0)}"
                f" obs={counts.get('observations', 0)}"
                f" findings={counts.get('findings', 0)}"
            )
        console.print(f"[dim]        工具 {node} -> {tool} 完成 status={status}{suffix}[/dim]")
        highlights = event.get("highlights")
        if isinstance(highlights, list) and highlights:
            console.print(f"          [bold magenta]线索[/bold magenta] {'；'.join(str(item) for item in highlights)}")
        return

    if event_type == "agent_tool_finished":
        tool = str(event.get("tool") or "-")
        status = str(event.get("status") or "-")
        summary = event.get("summary")
        suffix = ""
        if isinstance(summary, dict) and isinstance(summary.get("counts"), dict):
            counts = summary["counts"]
            suffix = (
                f" endpoints={counts.get('endpoints', 0)}"
                f" params={counts.get('parameters', 0)}"
                f" obs={counts.get('observations', 0)}"
                f" findings={counts.get('findings', 0)}"
            )
        console.print(f"[dim]{prefix}工具 {tool} 完成 status={status}{suffix}[/dim]")
        if isinstance(summary, dict):
            print_payload_probe_progress(summary)
            hints = summary.get("security_hints")
            if isinstance(hints, list) and hints:
                console.print(f"      [bold magenta]线索[/bold magenta] {'；'.join(str(item) for item in hints)}")
        return

    if event_type == "workflow_node_error":
        node = str(event.get("node") or "-")
        console.print(f"      [red]工作流[/red] {node} 失败：{message}")
        return

    if event_type == "workflow_error_recovery":
        console.print(f"      [yellow]恢复[/yellow] {message}")
        return

    if event_type == "report_generated":
        console.print(f"[dim]{prefix}报告 {message}[/dim]")
        console.print(f"      [dim]Markdown: {event.get('report_markdown')}[/dim]")
        console.print(f"      [dim]JSON: {event.get('report_json')}[/dim]")
        return

    if event_type == "action_finished":
        console.print(f"[dim]{prefix}完成 {message}[/dim]")
        return

    if event_type == "needs_input":
        console.print(f"{prefix}[yellow]需要输入[/yellow] {message}")
        return

    if message:
        console.print(f"{prefix}{message}")


def print_agent_result(result: AgentRunResult) -> None:
    table = Table(title="Agent Result")
    table.add_column("Field")
    table.add_column("Value")
    table.add_row("run_id", result.run_id)
    table.add_row("target", result.target)
    table.add_row("status", result.status)
    table.add_row("findings", str(result.findings))
    table.add_row("tool_failures", str(result.tool_failures))
    table.add_row("run_dir", str(result.run_dir))
    table.add_row("report_md", str(result.report_markdown or "-"))
    table.add_row("report_json", str(result.report_json or "-"))
    if result.history_summary:
        table.add_row("history", json.dumps(result.history_summary, ensure_ascii=False))
    for note in result.notes:
        table.add_row("note", note)
    console.print(table)


@app.command()
def scan(
    target: Annotated[str, typer.Argument(help="Authorized URL, domain, IP, or asset label.")],
    config: Annotated[
        Path | None,
        typer.Option("--config", "-c", help="Path to config.yaml."),
    ] = None,
    authorized: Annotated[
        bool,
        typer.Option(
            "--authorized",
            help="Confirm you own the target or have explicit permission to test it.",
        ),
    ] = False,
) -> None:
    """Initialize a scan run for an authorized target."""

    app_config = load_config(config)
    if app_config.require_authorization_ack and not authorized:
        console.print(
            "[red]Refusing to initialize the scan without authorization confirmation.[/red]"
        )
        console.print("Re-run with [bold]--authorized[/bold] after confirming permission.")
        raise typer.Exit(code=2)

    try:
        scope = build_scope(target, app_config.safety)
        risk_policy = RiskPolicy.from_config(app_config.safety)
        rate_limit = RateLimit.from_config(app_config.safety)
    except (ScopeError, ValueError) as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=2) from exc

    record = create_run(
        target=scope.target.normalized,
        config=app_config,
        scope=scope.to_dict(),
        risk_policy=risk_policy.to_dict(),
        rate_limit=rate_limit.to_dict(),
    )

    table = Table(title="Scan Run Initialized")
    table.add_column("Field", style="bold")
    table.add_column("Value")
    table.add_row("run_id", record.run_id)
    table.add_row("target", record.target)
    table.add_row("status", record.status)
    table.add_row("discovery_mode", scope.mode)
    table.add_row("candidate_assets", "enabled" if scope.candidate_assets_enabled else "disabled")
    table.add_row("allowed_domains", ", ".join(scope.allowed_domains) or "-")
    table.add_row("allowed_ips", ", ".join(scope.allowed_ips) or "-")
    table.add_row("allowed_schemes", ", ".join(scope.allowed_schemes) or "-")
    table.add_row("port_policy", "any" if not scope.allowed_ports else "restricted")
    table.add_row("max_rps", str(rate_limit.max_requests_per_second))
    table.add_row("run_dir", str(record.run_dir))
    console.print(table)


@app.command()
def resume(
    run_id: Annotated[str, typer.Argument(help="Run id to resume.")],
    config: Annotated[
        Path | None,
        typer.Option("--config", "-c", help="Path to config.yaml."),
    ] = None,
    approved: Annotated[
        bool,
        typer.Option("--approved", help="Approve active workflow nodes while resuming."),
    ] = False,
    external_tools: Annotated[
        bool,
        typer.Option("--external-tools", help="Also run optional external tools during resume."),
    ] = False,
    nuclei: Annotated[
        bool,
        typer.Option("--nuclei", help="Also run nuclei during the safe scan node."),
    ] = False,
) -> None:
    """Resume an existing run through the stage 9 workflow."""

    app_config = load_config(config)
    try:
        metadata = load_run(run_id, app_config)
    except FileNotFoundError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=1) from exc

    table = Table(title="Run Metadata")
    table.add_column("Field", style="bold")
    table.add_column("Value")
    for key in (
        "run_id",
        "target",
        "status",
        "created_at",
        "db_started_at",
        "db_finished_at",
        "run_dir",
        "config_source",
    ):
        table.add_row(key, str(metadata.get(key)))
    console.print(table)
    state = execute_workflow_for_metadata(
        run_id=run_id,
        metadata=metadata,
        app_config=app_config,
        approved=approved,
        external_tools=external_tools,
        nuclei=nuclei,
        resume=True,
    )
    print_workflow_result(state)


@app.command()
def report(
    run_id: Annotated[str, typer.Argument(help="Run id to report.")],
    config: Annotated[
        Path | None,
        typer.Option("--config", "-c", help="Path to config.yaml."),
    ] = None,
) -> None:
    """Regenerate Markdown and JSON reports for a run."""

    app_config = load_config(config)
    try:
        metadata = load_run(run_id, app_config)
    except FileNotFoundError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=1) from exc

    store = MemoryStore(Path(str(metadata["db_path"])))
    store.initialize()
    report_data = build_report_data(store, run_id, metadata)
    report_path = write_markdown_report(report_data, Path(str(metadata["run_dir"])) / "report.md")
    json_path = write_json_report(report_data, Path(str(metadata["run_dir"])) / "report.json")

    table = Table(title="Report Generated")
    table.add_column("Field")
    table.add_column("Value")
    table.add_row("run_id", run_id)
    table.add_row("markdown", str(report_path))
    table.add_row("json", str(json_path))
    table.add_row("findings", str(report_data["findings"]["total"]))
    table.add_row("tool_failures", str(len(report_data["failures_and_limitations"]["failed_tools"])))
    console.print(table)


@app.command("agent-run")
def agent_run(
    run_id: Annotated[str, typer.Argument(help="Run id to execute through the workflow.")],
    config: Annotated[
        Path | None,
        typer.Option("--config", "-c", help="Path to config.yaml."),
    ] = None,
    approved: Annotated[
        bool,
        typer.Option("--approved", help="Approve active workflow nodes."),
    ] = False,
    external_tools: Annotated[
        bool,
        typer.Option("--external-tools", help="Also run optional external tools."),
    ] = False,
    nuclei: Annotated[
        bool,
        typer.Option("--nuclei", help="Also run nuclei during the safe scan node."),
    ] = False,
    fresh: Annotated[
        bool,
        typer.Option("--fresh", help="Start workflow from INIT even if previous steps exist."),
    ] = False,
) -> None:
    """Run the stage 9 workflow for an initialized scan."""

    app_config = load_config(config)
    try:
        metadata = load_run(run_id, app_config)
    except FileNotFoundError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=1) from exc
    state = execute_workflow_for_metadata(
        run_id=run_id,
        metadata=metadata,
        app_config=app_config,
        approved=approved,
        external_tools=external_tools,
        nuclei=nuclei,
        resume=not fresh,
    )
    print_workflow_result(state)


@app.command("asset-scope")
def asset_scope(
    run_id: Annotated[str, typer.Argument(help="Run id that owns the asset.")],
    asset_id: Annotated[int, typer.Argument(help="Asset id to update.")],
    scope_status: Annotated[
        str,
        typer.Argument(help="New scope status: candidate, in_scope, or out_of_scope."),
    ],
    config: Annotated[
        Path | None,
        typer.Option("--config", "-c", help="Path to config.yaml."),
    ] = None,
) -> None:
    """Promote or exclude a discovered candidate asset."""

    app_config = load_config(config)
    db_path = app_config.runs_dir / run_id / "run.db"
    if not db_path.exists():
        console.print(f"[red]Run database not found: {db_path}[/red]")
        raise typer.Exit(code=1)

    store = MemoryStore(db_path)
    store.initialize()
    metadata = load_run(run_id, app_config)
    try:
        if scope_status == "in_scope":
            promote_assets_to_scope(
                store=store,
                run_id=run_id,
                metadata=metadata,
                asset_ids=[asset_id],
            )
        else:
            store.update_asset_scope_status_for_run(run_id, asset_id, scope_status)
    except ValueError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=2) from exc

    asset = store.fetch_one(
        """
        SELECT id, host, ip, port, scheme, scope_status, source
        FROM assets
        WHERE id = ? AND run_id = ?
        """,
        (asset_id, run_id),
    )

    table = Table(title="Asset Scope Updated")
    table.add_column("Field", style="bold")
    table.add_column("Value")
    for key in ("id", "host", "ip", "port", "scheme", "scope_status", "source"):
        table.add_row(key, str(asset.get(key) if asset else None))
    console.print(table)


@app.command("llm-test")
def llm_test(
    config: Annotated[
        Path | None,
        typer.Option("--config", "-c", help="Path to config.yaml."),
    ] = None,
) -> None:
    """Verify that the configured LLM provider can be reached."""

    try:
        app_config = load_config(config)
    except ValueError as exc:
        console.print(f"[red]{exc}[/red]")
        console.print("Check your .env values and config.yaml placeholders.")
        raise typer.Exit(code=2) from exc

    llm_config = app_config.llm
    provider = str(llm_config.get("provider", "openai"))
    model = str(llm_config.get("model", "gpt-5.5"))

    table = Table(title="LLM Configuration")
    table.add_column("Field", style="bold")
    table.add_column("Value")
    table.add_row("provider", provider)
    table.add_row("model", model)
    table.add_row("api_key", api_key_display_value(str(llm_config.get("api_key", ""))))
    table.add_row("base_url", str(llm_config.get("base_url", "")))
    console.print(table)

    try:
        result = check_llm_connection(llm_config)
    except LLMConfigError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=2) from exc

    if result.status != "ok":
        console.print(f"[red]LLM status: {result.status}[/red]")
        console.print(result.message)
        raise typer.Exit(code=1)

    console.print(f"[green]LLM status: {result.status}[/green]")
    console.print(f"Response: {result.message}")


@app.command()
def tools() -> None:
    """List tool registry status."""

    registry = default_registry()
    table = Table(title="Registered Tools")
    table.add_column("Tool")
    table.add_column("Risk")
    table.add_column("Approval")
    table.add_column("Scope Check")
    table.add_column("Description")
    for tool in registry.list():
        spec = tool.spec
        table.add_row(
            spec.name,
            spec.risk_level.value,
            "yes" if spec.requires_approval else "no",
            "active" if spec.active_target_required else ("target" if spec.target_scope_required else "no"),
            spec.description,
        )
    console.print(table)
    if registry.plugin_errors:
        error_table = Table(title="Plugin Load Errors")
        error_table.add_column("Error")
        for error in registry.plugin_errors:
            error_table.add_row(error)
        console.print(error_table)


@app.command("tool-run")
def tool_run(
    run_id: Annotated[str, typer.Argument(help="Run id that owns this tool call.")],
    tool_name: Annotated[str, typer.Argument(help="Registered tool name.")],
    input_json: Annotated[str, typer.Argument(help="Tool input as a JSON object.")],
    config: Annotated[
        Path | None,
        typer.Option("--config", "-c", help="Path to config.yaml."),
    ] = None,
    approved: Annotated[
        bool,
        typer.Option("--approved", help="Approve a tool that requires explicit approval."),
    ] = False,
) -> None:
    """Run a registered tool through the stage 3 executor."""

    app_config = load_config(config)
    try:
        metadata = load_run(run_id, app_config)
    except FileNotFoundError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=1) from exc

    try:
        tool_input = json.loads(input_json)
    except json.JSONDecodeError as exc:
        console.print(f"[red]Tool input must be a JSON object: {exc}[/red]")
        raise typer.Exit(code=2) from exc
    if not isinstance(tool_input, dict):
        console.print("[red]Tool input must be a JSON object.[/red]")
        raise typer.Exit(code=2)

    db_path = Path(str(metadata["db_path"]))
    store = MemoryStore(db_path)
    store.initialize()
    executor = ToolExecutor(
        registry=default_registry(),
        store=store,
        risk_policy=RiskPolicy.from_config(app_config.safety),
    )
    context = ToolCallContext(
        run_id=run_id,
        run_dir=Path(str(metadata["run_dir"])),
        scope=scope_from_metadata(metadata),
        approved=approved,
    )
    execution = executor.execute(tool_name, tool_input, context)

    table = Table(title="Tool Run Result")
    table.add_column("Field", style="bold")
    table.add_column("Value")
    table.add_row("tool_run_id", str(execution.tool_run_id))
    table.add_row("tool", tool_name)
    table.add_row("status", execution.result.status.value)
    table.add_row("error_type", execution.result.error_type.value if execution.result.error_type else "-")
    table.add_row("message", execution.result.message or "-")
    table.add_row("stdout_path", execution.stdout_path or "-")
    table.add_row("stderr_path", execution.stderr_path or "-")
    console.print(table)


@app.command()
def recon(
    run_id: Annotated[str, typer.Argument(help="Run id to run basic reconnaissance for.")],
    config: Annotated[
        Path | None,
        typer.Option("--config", "-c", help="Path to config.yaml."),
    ] = None,
    external_tools: Annotated[
        bool,
        typer.Option("--external-tools", help="Also run optional external tools such as httpx/port_scan."),
    ] = False,
    approved: Annotated[
        bool,
        typer.Option("--approved", help="Approve active external reconnaissance such as port_scan."),
    ] = False,
) -> None:
    """Run stage 4 low-risk reconnaissance tools for a scan run."""

    app_config = load_config(config)
    try:
        metadata = load_run(run_id, app_config)
    except FileNotFoundError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=1) from exc

    target_url = str(metadata["target"])
    db_path = Path(str(metadata["db_path"]))
    store = MemoryStore(db_path)
    store.initialize()
    context = ToolCallContext(
        run_id=run_id,
        run_dir=Path(str(metadata["run_dir"])),
        scope=scope_from_metadata(metadata),
        approved=approved,
    )
    executor = ToolExecutor(
        registry=default_registry(),
        store=store,
        risk_policy=RiskPolicy(
            allow_passive=True,
            allow_active=approved,
            allow_intrusive=False,
        ),
    )

    tool_inputs = [
        ("web_probe", {"url": target_url}),
        ("dns_probe", {"url": target_url}),
        ("robots_probe", {"url": target_url}),
        ("sitemap_probe", {"url": target_url}),
    ]
    if target_url.startswith("https://"):
        tool_inputs.append(("tls_probe", {"url": target_url}))
    if external_tools:
        tool_inputs.append(("pd_httpx", {"url": target_url}))
        tool_inputs.append(("port_scan", {"url": target_url}))

    table = Table(title="Recon Results")
    table.add_column("Tool")
    table.add_column("Status")
    table.add_column("Error")
    table.add_column("Message")
    table.add_column("Tool Run")
    for tool_name, tool_input in tool_inputs:
        execution = executor.execute(tool_name, tool_input, context)
        table.add_row(
            tool_name,
            execution.result.status.value,
            execution.result.error_type.value if execution.result.error_type else "-",
            execution.result.message or "-",
            str(execution.tool_run_id),
        )
    console.print(table)


@app.command()
def crawl(
    run_id: Annotated[str, typer.Argument(help="Run id to crawl for endpoints and parameters.")],
    config: Annotated[
        Path | None,
        typer.Option("--config", "-c", help="Path to config.yaml."),
    ] = None,
    external_tools: Annotated[
        bool,
        typer.Option("--external-tools", help="Also run optional external crawlers such as katana."),
    ] = False,
) -> None:
    """Run stage 5 endpoint and parameter discovery tools."""

    app_config = load_config(config)
    try:
        metadata = load_run(run_id, app_config)
    except FileNotFoundError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=1) from exc

    target_url = str(metadata["target"])
    db_path = Path(str(metadata["db_path"]))
    store = MemoryStore(db_path)
    store.initialize()
    context = ToolCallContext(
        run_id=run_id,
        run_dir=Path(str(metadata["run_dir"])),
        scope=scope_from_metadata(metadata),
    )
    executor = ToolExecutor(
        registry=default_registry(),
        store=store,
        risk_policy=RiskPolicy.from_config(app_config.safety),
    )

    tool_inputs = [("site_crawl", {"url": target_url})]
    if external_tools:
        tool_inputs.append(("katana", {"url": target_url, "depth": 2}))
        tool_inputs.append(("swagger_probe", {"url": target_url}))
        tool_inputs.append(("playwright_crawl", {"url": target_url}))

    table = Table(title="Crawl Results")
    table.add_column("Tool")
    table.add_column("Status")
    table.add_column("Error")
    table.add_column("Message")
    table.add_column("Tool Run")
    for tool_name, tool_input in tool_inputs:
        execution = executor.execute(tool_name, tool_input, context)
        table.add_row(
            tool_name,
            execution.result.status.value,
            execution.result.error_type.value if execution.result.error_type else "-",
            execution.result.message or "-",
            str(execution.tool_run_id),
        )
    console.print(table)


@app.command()
def surface(
    run_id: Annotated[str, typer.Argument(help="Run id to model attack surface for.")],
    config: Annotated[
        Path | None,
        typer.Option("--config", "-c", help="Path to config.yaml."),
    ] = None,
) -> None:
    """Build and persist an attack surface model from discovered endpoints and parameters."""

    app_config = load_config(config)
    try:
        metadata = load_run(run_id, app_config)
    except FileNotFoundError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=1) from exc

    store = MemoryStore(Path(str(metadata["db_path"])))
    store.initialize()
    observation_id = persist_attack_surface(store, run_id)
    surface_model = build_attack_surface(store, run_id)

    table = Table(title="Attack Surface")
    table.add_column("Field")
    table.add_column("Value")
    table.add_row("observation_id", str(observation_id))
    table.add_row("endpoint_count", str(surface_model["endpoint_count"]))
    table.add_row("parameter_count", str(surface_model["parameter_count"]))
    for category, count in compact_surface_for_table(surface_model):
        table.add_row(category, str(count))
    console.print(table)


@app.command("openapi-import")
def openapi_import(
    run_id: Annotated[str, typer.Argument(help="Run id to import OpenAPI endpoints into.")],
    source: Annotated[str, typer.Argument(help="OpenAPI/Swagger JSON/YAML file path or URL.")],
    config: Annotated[
        Path | None,
        typer.Option("--config", "-c", help="Path to config.yaml."),
    ] = None,
    base_url: Annotated[
        str | None,
        typer.Option("--base-url", help="Base URL to use when the document has no servers/host."),
    ] = None,
) -> None:
    """Import endpoints and parameters from an OpenAPI/Swagger document."""

    app_config = load_config(config)
    try:
        metadata = load_run(run_id, app_config)
        document = load_openapi_document(source)
        endpoints = extract_openapi_endpoints(document, base_url)
    except (FileNotFoundError, ValueError, OSError) as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=1) from exc

    store = MemoryStore(Path(str(metadata["db_path"])))
    store.initialize()
    endpoint_count = 0
    parameter_count = 0
    for endpoint in endpoints:
        endpoint_id = store.insert_endpoint(
            run_id=run_id,
            method=endpoint.method,
            url=endpoint.url,
            source="openapi_import",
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
        source_tool="openapi_import",
        observation_type="openapi_import_summary",
        value={"source": source, "endpoints": endpoint_count, "parameters": parameter_count},
        confidence=0.9,
    )

    table = Table(title="OpenAPI Import")
    table.add_column("Field")
    table.add_column("Value")
    table.add_row("run_id", run_id)
    table.add_row("source", source)
    table.add_row("endpoints", str(endpoint_count))
    table.add_row("parameters", str(parameter_count))
    console.print(table)


@app.command("traffic-import")
def traffic_import(
    run_id: Annotated[str, typer.Argument(help="Run id to import Burp/HAR/raw HTTP requests into.")],
    source: Annotated[Path, typer.Argument(help="Burp XML, HAR, JSON/YAML, .http, .req, or .txt file.")],
    config: Annotated[
        Path | None,
        typer.Option("--config", "-c", help="Path to config.yaml."),
    ] = None,
) -> None:
    """Import captured HTTP traffic as replayable endpoint templates."""

    app_config = load_config(config)
    try:
        metadata = load_run(run_id, app_config)
        requests = load_traffic_requests(source)
    except (FileNotFoundError, ValueError, OSError) as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=1) from exc

    store = MemoryStore(Path(str(metadata["db_path"])))
    store.initialize()
    summary = persist_imported_requests(store, run_id, requests)

    table = Table(title="Traffic Import")
    table.add_column("Field")
    table.add_column("Value")
    table.add_row("run_id", run_id)
    table.add_row("source", str(source))
    table.add_row("requests", str(summary["requests"]))
    table.add_row("endpoints", str(summary["endpoints"]))
    table.add_row("parameters", str(summary["parameters"]))
    console.print(table)


@app.command("safe-scan")
def safe_scan(
    run_id: Annotated[str, typer.Argument(help="Run id to scan with low-risk checks.")],
    config: Annotated[
        Path | None,
        typer.Option("--config", "-c", help="Path to config.yaml."),
    ] = None,
    approved: Annotated[
        bool,
        typer.Option("--approved", help="Approve low-risk active checks for in-scope targets."),
    ] = False,
) -> None:
    """Run stage 6 low-risk exposure and misconfiguration checks."""

    if not approved:
        console.print("[red]safe-scan requires --approved for low-risk active checks.[/red]")
        raise typer.Exit(code=2)

    app_config = load_config(config)
    try:
        metadata = load_run(run_id, app_config)
    except FileNotFoundError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=1) from exc

    db_path = Path(str(metadata["db_path"]))
    store = MemoryStore(db_path)
    store.initialize()
    endpoint_urls = fetch_endpoint_urls(store, run_id)
    context = ToolCallContext(
        run_id=run_id,
        run_dir=Path(str(metadata["run_dir"])),
        scope=scope_from_metadata(metadata),
        approved=True,
    )
    executor = ToolExecutor(
        registry=default_registry(),
        store=store,
        risk_policy=RiskPolicy(
            allow_passive=True,
            allow_active=True,
            allow_intrusive=False,
        ),
    )
    execution = executor.execute(
        "safe_scan",
        {"url": str(metadata["target"]), "endpoint_urls": endpoint_urls},
        context,
    )

    table = Table(title="Safe Scan Results")
    table.add_column("Field")
    table.add_column("Value")
    table.add_row("tool_run_id", str(execution.tool_run_id))
    table.add_row("status", execution.result.status.value)
    table.add_row("error", execution.result.error_type.value if execution.result.error_type else "-")
    table.add_row("findings", str(len(execution.result.output.get("findings", []))))
    console.print(table)


@app.command("nuclei-scan")
def nuclei_scan(
    run_id: Annotated[str, typer.Argument(help="Run id to scan with nuclei.")],
    config: Annotated[
        Path | None,
        typer.Option("--config", "-c", help="Path to config.yaml."),
    ] = None,
    approved: Annotated[
        bool,
        typer.Option("--approved", help="Approve active nuclei scanning for in-scope targets."),
    ] = False,
) -> None:
    """Run stage 7 nuclei template scanning."""

    if not approved:
        console.print("[red]nuclei-scan requires --approved.[/red]")
        raise typer.Exit(code=2)

    app_config = load_config(config)
    try:
        metadata = load_run(run_id, app_config)
    except FileNotFoundError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=1) from exc

    db_path = Path(str(metadata["db_path"]))
    store = MemoryStore(db_path)
    store.initialize()
    endpoint_urls = fetch_endpoint_urls(store, run_id)
    context = ToolCallContext(
        run_id=run_id,
        run_dir=Path(str(metadata["run_dir"])),
        scope=scope_from_metadata(metadata),
        approved=True,
    )
    nuclei_config = app_config.nuclei
    selection_plan = select_nuclei_templates(
        store=store,
        run_id=run_id,
        nuclei_config=nuclei_config,
        project_root=app_config.project_root,
    )
    store.insert_observation(
        run_id=run_id,
        source_tool="nuclei_selector",
        observation_type="nuclei_template_plan",
        value=selection_plan.to_observation(),
        confidence=0.85,
    )
    executor = ToolExecutor(
        registry=default_registry(),
        store=store,
        risk_policy=RiskPolicy(
            allow_passive=True,
            allow_active=True,
            allow_intrusive=False,
        ),
    )
    execution = executor.execute(
        "nuclei",
        {
            "url": str(metadata["target"]),
            "endpoint_urls": endpoint_urls,
            "templates": selection_plan.templates,
            "tags": selection_plan.tags,
            "exclude_tags": selection_plan.exclude_tags,
            "severity": nuclei_config.get("severity", []),
            "rate_limit": nuclei_config.get("rate_limit", 2),
            "max_targets": nuclei_config.get("max_targets", 100),
        },
        context,
    )

    table = Table(title="Nuclei Scan Results")
    table.add_column("Field")
    table.add_column("Value")
    table.add_row("tool_run_id", str(execution.tool_run_id))
    table.add_row("status", execution.result.status.value)
    table.add_row("error", execution.result.error_type.value if execution.result.error_type else "-")
    table.add_row("findings", str(len(execution.result.output.get("findings", []))))
    table.add_row("selection_mode", selection_plan.mode)
    table.add_row("selected_templates", str(len(selection_plan.templates)))
    table.add_row("selected_tags", ", ".join(selection_plan.tags) or "-")
    console.print(table)


@app.command("business-scan")
def business_scan(
    run_id: Annotated[str, typer.Argument(help="Run id to test with authenticated API replay.")],
    config: Annotated[
        Path | None,
        typer.Option("--config", "-c", help="Path to config.yaml."),
    ] = None,
    approved: Annotated[
        bool,
        typer.Option("--approved", help="Approve safe authenticated replay checks."),
    ] = False,
    allow_unsafe_methods: Annotated[
        bool,
        typer.Option(
            "--allow-unsafe-methods",
            help="Also replay non-GET/HEAD/OPTIONS endpoints. Disabled by default.",
        ),
    ] = False,
) -> None:
    """Run stage 11 authenticated business-logic checks."""

    if not approved:
        console.print("[red]business-scan requires --approved for authenticated replay checks.[/red]")
        raise typer.Exit(code=2)

    app_config = load_config(config)
    try:
        metadata = load_run(run_id, app_config)
        profiles = load_auth_profiles(app_config.auth, app_config.project_root)
    except (FileNotFoundError, ValueError) as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=1) from exc
    if len(profiles) < 2:
        console.print("[red]business-scan requires at least two auth.profiles entries.[/red]")
        raise typer.Exit(code=2)

    store = MemoryStore(Path(str(metadata["db_path"])))
    store.initialize()
    endpoints = fetch_endpoints(store, run_id)
    auth_config = app_config.auth
    mutation_config = auth_config.get("parameter_mutation", {})
    if not isinstance(mutation_config, dict):
        mutation_config = {}
    execution = execute_business_scan(
        run_id=run_id,
        metadata=metadata,
        store=store,
        profiles=profiles,
        endpoints=endpoints,
        allow_unsafe_methods=allow_unsafe_methods
        or bool(auth_config.get("allow_unsafe_methods", False)),
        parameter_mutation=bool(mutation_config.get("enabled", True)),
        max_mutations_per_endpoint=int(mutation_config.get("max_mutations_per_endpoint", 3)),
        max_endpoints=int(auth_config.get("max_replay_endpoints", 100)),
    )

    table = Table(title="Business Logic Scan Results")
    table.add_column("Field")
    table.add_column("Value")
    table.add_row("tool_run_id", str(execution.tool_run_id))
    table.add_row("status", execution.result.status.value)
    table.add_row("error", execution.result.error_type.value if execution.result.error_type else "-")
    table.add_row("profiles", ", ".join(profiles))
    table.add_row("endpoints", str(len(endpoints)))
    table.add_row("findings", str(len(execution.result.output.get("findings", []))))
    console.print(table)


@app.command()
def compare(
    run_id: Annotated[str, typer.Argument(help="Current run id to compare.")],
    config: Annotated[
        Path | None,
        typer.Option("--config", "-c", help="Path to config.yaml."),
    ] = None,
    baseline_run_id: Annotated[
        str | None,
        typer.Option("--baseline-run-id", help="Baseline run id. Defaults to latest same-target run."),
    ] = None,
) -> None:
    """Compare current findings against an earlier run."""

    app_config = load_config(config)
    try:
        metadata = load_run(run_id, app_config)
    except FileNotFoundError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=1) from exc
    store = MemoryStore(Path(str(metadata["db_path"])))
    store.initialize()
    if baseline_run_id:
        baseline_db = app_config.runs_dir / baseline_run_id / "run.db"
    else:
        baseline_db = find_latest_baseline_run(
            app_config.runs_dir,
            run_id,
            str(metadata.get("target")),
        )
    if baseline_db is None or not baseline_db.exists():
        console.print("[red]No baseline run database found.[/red]")
        raise typer.Exit(code=1)

    result = compare_runs(store, run_id, baseline_db)
    store.insert_observation(
        run_id=run_id,
        source_tool="history_compare",
        observation_type="history_compare",
        value=result,
        confidence=1.0,
    )

    table = Table(title="History Compare")
    table.add_column("Field")
    table.add_column("Value")
    table.add_row("baseline_run_id", str(result["baseline_run_id"]))
    table.add_row("current_run_id", run_id)
    for key, value in result["summary"].items():
        table.add_row(str(key), str(value))
    console.print(table)


@app.command("finding-feedback")
def finding_feedback(
    run_id: Annotated[str, typer.Argument(help="Run id that owns the finding.")],
    finding_id: Annotated[int, typer.Argument(help="Finding id to annotate.")],
    verdict: Annotated[
        str,
        typer.Argument(help="Feedback verdict: accepted, false_positive, or needs_review."),
    ],
    config: Annotated[
        Path | None,
        typer.Option("--config", "-c", help="Path to config.yaml."),
    ] = None,
    note: Annotated[
        str | None,
        typer.Option("--note", help="Human review note."),
    ] = None,
) -> None:
    """Record human feedback for a finding."""

    app_config = load_config(config)
    try:
        metadata = load_run(run_id, app_config)
    except FileNotFoundError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=1) from exc
    store = MemoryStore(Path(str(metadata["db_path"])))
    store.initialize()
    try:
        feedback_id = store.insert_finding_feedback(run_id, finding_id, verdict, note)
    except ValueError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=2) from exc

    table = Table(title="Finding Feedback")
    table.add_column("Field")
    table.add_column("Value")
    table.add_row("feedback_id", str(feedback_id))
    table.add_row("run_id", run_id)
    table.add_row("finding_id", str(finding_id))
    table.add_row("verdict", verdict)
    table.add_row("note", note or "-")
    console.print(table)


def execute_workflow_for_metadata(
    *,
    run_id: str,
    metadata: dict[str, object],
    app_config: object,
    approved: bool,
    external_tools: bool,
    nuclei: bool,
    resume: bool,
):
    store = MemoryStore(Path(str(metadata["db_path"])))
    store.initialize()
    return run_workflow(
        run_id=run_id,
        target=str(metadata["target"]),
        run_dir=Path(str(metadata["run_dir"])),
        store=store,
        config=app_config,
        scope=scope_from_metadata(metadata),
        options=WorkflowOptions(
            approved_active=approved,
            external_tools=external_tools,
            run_nuclei=nuclei,
        ),
        resume=resume,
    )


def print_workflow_result(state: object) -> None:
    current_node = getattr(state, "current_node")
    error = getattr(state, "error")
    completed_nodes = getattr(state, "completed_nodes")
    store = getattr(state, "store")
    run_id = str(getattr(state, "run_id"))
    steps = store.list_workflow_steps(run_id)

    table = Table(title="Workflow Result")
    table.add_column("Field")
    table.add_column("Value")
    table.add_row("run_id", run_id)
    table.add_row("current_node", getattr(current_node, "value", str(current_node)))
    table.add_row("completed_this_run", str(len(completed_nodes)))
    table.add_row("error", str(error.get("message")) if isinstance(error, dict) else "-")
    console.print(table)

    steps_table = Table(title="Workflow Steps")
    steps_table.add_column("Node")
    steps_table.add_column("Status")
    steps_table.add_column("Finished")
    for step in steps:
        steps_table.add_row(
            str(step["node_name"]),
            str(step["status"]),
            str(step["finished_at"] or "-"),
        )
    console.print(steps_table)


def fetch_endpoint_urls(store: MemoryStore, run_id: str) -> list[str]:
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


def fetch_endpoints(store: MemoryStore, run_id: str) -> list[dict[str, object]]:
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


def execute_business_scan(
    *,
    run_id: str,
    metadata: dict[str, object],
    store: MemoryStore,
    profiles: dict[str, AuthProfile],
    endpoints: list[dict[str, object]],
    allow_unsafe_methods: bool,
    parameter_mutation: bool,
    max_mutations_per_endpoint: int,
    max_endpoints: int,
):
    context = ToolCallContext(
        run_id=run_id,
        run_dir=Path(str(metadata["run_dir"])),
        scope=scope_from_metadata(metadata),
        approved=True,
        auth_profiles=profiles,
    )
    executor = ToolExecutor(
        registry=default_registry(),
        store=store,
        risk_policy=RiskPolicy(
            allow_passive=True,
            allow_active=True,
            allow_intrusive=False,
        ),
    )
    return executor.execute(
        "business_logic",
        {
            "url": str(metadata["target"]),
            "endpoints": endpoints,
            "profile_names": sorted(profiles),
            "allow_unsafe_methods": allow_unsafe_methods,
            "parameter_mutation": parameter_mutation,
            "max_mutations_per_endpoint": max_mutations_per_endpoint,
            "max_endpoints": max_endpoints,
        },
        context,
    )


def scope_from_metadata(metadata: dict[str, object]) -> Scope:
    raw_scope = metadata.get("scope")
    if not isinstance(raw_scope, dict):
        raise typer.BadParameter("Run metadata does not contain scope information.")
    raw_target = raw_scope.get("target")
    if not isinstance(raw_target, dict):
        raise typer.BadParameter("Run metadata does not contain target scope information.")

    target = Target(
        raw=str(raw_target.get("raw", "")),
        normalized=str(raw_target.get("normalized", "")),
        kind=str(raw_target.get("kind", "")),
        host=str(raw_target.get("host", "")),
        scheme=raw_target.get("scheme") if isinstance(raw_target.get("scheme"), str) else None,
        port=raw_target.get("port") if isinstance(raw_target.get("port"), int) else None,
    )
    return Scope(
        target=target,
        mode=str(raw_scope.get("mode", "broad")),
        candidate_assets_enabled=bool(raw_scope.get("candidate_assets_enabled", True)),
        active_testing_requires_in_scope=bool(
            raw_scope.get("active_testing_requires_in_scope", True)
        ),
        allowed_domains=tuple(str(item) for item in raw_scope.get("allowed_domains", [])),
        allowed_ips=tuple(str(item) for item in raw_scope.get("allowed_ips", [])),
        allowed_schemes=tuple(str(item) for item in raw_scope.get("allowed_schemes", [])),
        allowed_ports=tuple(int(item) for item in raw_scope.get("allowed_ports", [])),
        max_depth=raw_scope.get("max_depth") if isinstance(raw_scope.get("max_depth"), int) else None,
    )
