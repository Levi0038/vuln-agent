from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def render_markdown_report(report: dict[str, Any]) -> str:
    lines: list[str] = []
    run = report["run"]
    lines.append(f"# Vulnerability Scan Report: {run.get('target')}")
    lines.append("")
    lines.append(f"- Run ID: `{run.get('id')}`")
    lines.append(f"- Status: `{run.get('status')}`")
    lines.append(f"- Generated At: `{report.get('generated_at')}`")
    lines.append("")
    render_scope(lines, report)
    render_config(lines, report)
    render_assets(lines, report)
    render_endpoints(lines, report)
    render_feature_research(lines, report)
    render_findings(lines, report)
    render_feedback(lines, report)
    render_tool_runs(lines, report)
    render_failures(lines, report)
    return "\n".join(lines).rstrip() + "\n"


def write_markdown_report(report: dict[str, Any], path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_markdown_report(report), encoding="utf-8")
    return path


def render_scope(lines: list[str], report: dict[str, Any]) -> None:
    scope = report.get("scope", {})
    target = scope.get("target", {})
    lines.extend(
        [
            "## 扫描范围",
            "",
            f"- Target: `{target.get('normalized_target', report['run'].get('target'))}`",
            f"- Discovery Mode: `{scope.get('mode', '-')}`",
            f"- Allowed Domains: {format_list(scope.get('allowed_domains', []))}",
            f"- Allowed IPs: {format_list(scope.get('allowed_ips', []))}",
            f"- Allowed Schemes: {format_list(scope.get('allowed_schemes', []))}",
            f"- Allowed Ports: {format_list(scope.get('allowed_ports', []))}",
            "",
        ]
    )


def render_config(lines: list[str], report: dict[str, Any]) -> None:
    config = report.get("config", {})
    safety = config.get("safety", {}) if isinstance(config.get("safety"), dict) else {}
    nuclei = config.get("nuclei", {}) if isinstance(config.get("nuclei"), dict) else {}
    lines.extend(
        [
            "## 运行配置",
            "",
            f"- Max RPS: `{safety.get('max_requests_per_second', '-')}`",
            f"- Passive Allowed: `{safety.get('allow_passive', '-')}`",
            f"- Active Allowed By Default: `{safety.get('allow_active', '-')}`",
            f"- Nuclei Rate Limit: `{nuclei.get('rate_limit', '-')}`",
            "",
        ]
    )


def render_assets(lines: list[str], report: dict[str, Any]) -> None:
    assets = report["assets"]
    lines.extend(
        [
            "## 资产概览",
            "",
            f"- Total Assets: `{assets['total']}`",
            f"- By Scope: `{json.dumps(assets['by_scope'], ensure_ascii=False)}`",
            "",
        ]
    )
    render_table(
        lines,
        ["Host", "Scope", "Service", "Source"],
        [
            [
                item.get("host", ""),
                item.get("scope_status", ""),
                item.get("service") or "-",
                item.get("source", ""),
            ]
            for item in assets.get("items", [])[:20]
        ],
    )


def render_endpoints(lines: list[str], report: dict[str, Any]) -> None:
    endpoints = report["endpoints"]
    lines.extend(
        [
            "## 端点统计",
            "",
            f"- Total Endpoints: `{endpoints['total']}`",
            f"- By Source: `{json.dumps(endpoints['by_source'], ensure_ascii=False)}`",
            "",
        ]
    )


def render_feature_research(lines: list[str], report: dict[str, Any]) -> None:
    feature_research = report.get("feature_research") if isinstance(report.get("feature_research"), dict) else {}
    features = feature_research.get("features") if isinstance(feature_research.get("features"), list) else []
    lines.extend(["## 功能点研究", ""])
    if not features:
        lines.extend(["No feature map was derived from the current evidence.", ""])
        return
    for feature in features[:12]:
        if not isinstance(feature, dict):
            continue
        lines.extend(
            [
                f"### {feature.get('name') or '未知功能'}",
                "",
                f"- Feature ID: `{feature.get('feature_id')}`",
                f"- Category: `{feature.get('category')}`",
                f"- Confidence: `{feature.get('confidence')}`",
                f"- Auth Required Guess: `{feature.get('auth_required_guess')}`",
                f"- State Changing Guess: `{feature.get('state_changing_guess')}`",
                f"- Parameters: {format_list(feature.get('parameters', []))}",
                "",
            ]
        )
        evidence = feature.get("evidence") if isinstance(feature.get("evidence"), list) else []
        if evidence:
            lines.append("Evidence:")
            for item in evidence[:5]:
                lines.append(f"- {item}")
            lines.append("")
        endpoints = feature.get("endpoints") if isinstance(feature.get("endpoints"), list) else []
        if endpoints:
            render_table(
                lines,
                ["Method", "URL", "Source"],
                [
                    [
                        endpoint.get("method", ""),
                        endpoint.get("url", ""),
                        endpoint.get("source", ""),
                    ]
                    for endpoint in endpoints[:5]
                    if isinstance(endpoint, dict)
                ],
            )


def render_findings(lines: list[str], report: dict[str, Any]) -> None:
    findings = report["findings"]
    lines.extend(
        [
            "## 漏洞发现",
            "",
            f"- Total Findings: `{findings['total']}`",
            f"- By Severity: `{json.dumps(findings['by_severity'], ensure_ascii=False)}`",
            f"- By Status: `{json.dumps(findings['by_status'], ensure_ascii=False)}`",
            "",
        ]
    )
    if not findings["items"]:
        lines.extend(["No findings were recorded.", ""])
        return
    for finding in findings["items"]:
        lines.extend(
            [
                f"### {finding['title']}",
                "",
                f"- Severity: `{finding['severity']}`",
                f"- Status: `{finding['status']}`",
                f"- Confidence: `{finding['confidence']}`",
                f"- URL: `{finding.get('url') or '-'}`",
                f"- Verified At: `{finding.get('verified_at') or '-'}`",
                f"- Verification Note: {finding.get('verification_note') or '-'}",
                "",
                "#### 证据",
                "",
                "```json",
                json.dumps(finding.get("evidence", {}), ensure_ascii=False, indent=2)[:4000],
                "```",
                "",
                "#### 复现步骤",
                "",
            ]
        )
        for step in finding.get("reproduction", []):
            lines.append(f"1. {step}")
        hypothesis = finding.get("llm_hypothesis")
        if isinstance(hypothesis, dict):
            lines.extend(["", "#### LLM 验证假设", ""])
            lines.append(hypothesis.get("hypothesis", "-"))
            lines.extend(["", "#### LLM 建议验证步骤", ""])
            for step in hypothesis.get("verification_steps", []):
                lines.append(f"1. {step}")
        lines.extend(
            [
                "",
                "#### 修复建议",
                "",
                finding.get("remediation", "-"),
                "",
            ]
        )


def render_tool_runs(lines: list[str], report: dict[str, Any]) -> None:
    tool_runs = report["tool_runs"]
    lines.extend(
        [
            "## 工具运行记录",
            "",
            f"- Total Tool Runs: `{tool_runs['total']}`",
            f"- By Status: `{json.dumps(tool_runs['by_status'], ensure_ascii=False)}`",
            "",
        ]
    )
    render_table(
        lines,
        ["ID", "Tool", "Status", "Error", "Stdout", "Stderr"],
        [
            [
                str(item.get("id", "")),
                item.get("tool_name", ""),
                item.get("status", ""),
                item.get("error_type") or "-",
                item.get("stdout_path") or "-",
                item.get("stderr_path") or "-",
            ]
            for item in tool_runs.get("items", [])[:100]
        ],
    )


def render_feedback(lines: list[str], report: dict[str, Any]) -> None:
    feedback = report.get("feedback", [])
    lines.extend(["## 人工反馈", ""])
    if not feedback:
        lines.extend(["No human feedback was recorded.", ""])
        return
    render_table(
        lines,
        ["Finding", "Verdict", "Note", "Created"],
        [
            [
                str(item.get("finding_id", "")),
                item.get("verdict", ""),
                item.get("note") or "-",
                item.get("created_at", ""),
            ]
            for item in feedback
        ],
    )


def render_failures(lines: list[str], report: dict[str, Any]) -> None:
    failures = report["failures_and_limitations"]
    lines.extend(["## 失败与限制", ""])
    if failures["failed_tools"]:
        lines.append("### Failed Tools")
        lines.append("")
        for item in failures["failed_tools"]:
            lines.append(
                f"- `{item['tool_name']}` status `{item['status']}` error `{item.get('error_type') or '-'}`"
            )
        lines.append("")
    if failures.get("running_tools"):
        lines.append("### Running Tools")
        lines.append("")
        for item in failures["running_tools"]:
            lines.append(f"- `{item['tool_name']}` status `{item['status']}`")
        lines.append("")
    if failures["failed_workflow_steps"]:
        lines.append("### Failed Workflow Steps")
        lines.append("")
        for item in failures["failed_workflow_steps"]:
            lines.append(f"- `{item['node_name']}` status `{item['status']}`")
        lines.append("")
    if failures["limitations"]:
        lines.append("### Limitations")
        lines.append("")
        for item in failures["limitations"]:
            lines.append(f"- {item}")
        lines.append("")
    if (
        not failures["failed_tools"]
        and not failures.get("running_tools")
        and not failures["failed_workflow_steps"]
        and not failures["limitations"]
    ):
        lines.append("No tool failures or explicit limitations were recorded.")
        lines.append("")


def render_table(lines: list[str], headers: list[str], rows: list[list[Any]]) -> None:
    if not rows:
        lines.extend(["No rows.", ""])
        return
    lines.append("| " + " | ".join(headers) + " |")
    lines.append("| " + " | ".join("---" for _ in headers) + " |")
    for row in rows:
        lines.append("| " + " | ".join(escape_cell(str(value)) for value in row) + " |")
    lines.append("")


def format_list(value: list[Any]) -> str:
    if not value:
        return "-"
    return ", ".join(f"`{item}`" for item in value)


def escape_cell(value: str) -> str:
    return value.replace("|", "\\|").replace("\n", " ")
