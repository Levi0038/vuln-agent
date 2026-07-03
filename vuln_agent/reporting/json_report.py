from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from vuln_agent.analysis.feature_map import build_feature_map
from vuln_agent.analysis.semantic_hints import build_semantic_hints_from_observations
from vuln_agent.memory import MemoryStore


def build_report_data(
    store: MemoryStore,
    run_id: str,
    metadata: dict[str, Any],
) -> dict[str, Any]:
    run = store.get_run(run_id) or {}
    config = load_json_object(run.get("config_json"))
    target = fetch_one(
        store,
        """
        SELECT normalized_target, kind, host, scheme, port, discovery_mode, scope_json
        FROM targets
        WHERE run_id = ?
        ORDER BY id
        LIMIT 1
        """,
        (run_id,),
    )
    assets = fetch_all(
        store,
        """
        SELECT host, ip, port, scheme, service, title, scope_status, source
        FROM assets
        WHERE run_id = ?
        ORDER BY scope_status, host, port
        """,
        (run_id,),
    )
    endpoints = fetch_all(
        store,
        """
        SELECT method, url, status_code, source
        FROM endpoints
        WHERE run_id = ?
        ORDER BY id
        """,
        (run_id,),
    )
    findings = fetch_findings(store, run_id)
    tool_runs = fetch_tool_runs(store, run_id)
    artifacts = fetch_all(
        store,
        """
        SELECT type, path, description, tool_run_id, finding_id, created_at
        FROM artifacts
        WHERE run_id = ?
        ORDER BY id
        """,
        (run_id,),
    )
    feedback = fetch_all(
        store,
        """
        SELECT finding_id, dedup_key, evidence_hash, verdict, note, created_at
        FROM finding_feedback
        WHERE run_id = ?
        ORDER BY id
        """,
        (run_id,),
    )
    workflow_steps = store.list_workflow_steps(run_id)
    observations = fetch_recent_observations(store, run_id)
    feature_map = build_feature_map(
        {
            "attack_surface_hints": {
                "recent_endpoints": endpoints,
                "parameters": fetch_parameter_summaries(store, run_id),
            },
            "imported_requests": imported_request_summaries_from_observations(observations),
            "semantic_hints": build_semantic_hints_from_observations(observations),
        }
    )
    failures = summarize_failures(tool_runs, workflow_steps, endpoints, observations, target)
    agent_insights = build_agent_insights(observations)
    return {
        "generated_at": datetime.now(UTC).isoformat(),
        "run": {
            "id": run.get("id", run_id),
            "target": run.get("target") or metadata.get("target"),
            "status": run.get("status") or metadata.get("status"),
            "started_at": run.get("started_at") or metadata.get("created_at"),
            "finished_at": run.get("finished_at"),
            "run_dir": str(metadata.get("run_dir", "")),
        },
        "scope": build_scope_section(target),
        "config": config,
        "assets": {
            "total": len(assets),
            "by_scope": count_by(assets, "scope_status"),
            "items": assets[:200],
        },
        "endpoints": {
            "total": len(endpoints),
            "by_source": count_by(endpoints, "source"),
            "by_status": count_by(endpoints, "status_code"),
            "items": endpoints[:500],
        },
        "findings": {
            "total": len(findings),
            "by_severity": count_by(findings, "severity"),
            "by_status": count_by(findings, "status"),
            "items": findings,
        },
        "tool_runs": {
            "total": len(tool_runs),
            "by_status": count_by(tool_runs, "status"),
            "items": tool_runs,
        },
        "workflow_steps": workflow_steps,
        "observations": observations,
        "feature_research": {
            "features": feature_map[:20],
            "total": len(feature_map),
        },
        "artifacts": artifacts,
        "feedback": feedback,
        "failures_and_limitations": failures,
        "agent_insights": agent_insights,
    }


def write_json_report(report_data: dict[str, Any], path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        json.dump(report_data, handle, ensure_ascii=False, indent=2)
        handle.write("\n")
    return path


def fetch_findings(store: MemoryStore, run_id: str) -> list[dict[str, Any]]:
    hypotheses = fetch_finding_hypotheses(store, run_id)
    rows = fetch_all(
        store,
        """
        SELECT id, title, severity, confidence, status, url, evidence_json,
               dedup_key, evidence_hash, verified_at, verification_note,
               endpoint_id, tool_run_id, created_at
        FROM findings
        WHERE run_id = ?
        ORDER BY
            CASE severity
                WHEN 'critical' THEN 0
                WHEN 'high' THEN 1
                WHEN 'medium' THEN 2
                WHEN 'low' THEN 3
                ELSE 4
            END,
            id
        """,
        (run_id,),
    )
    for row in rows:
        row["evidence"] = load_json_object(row.pop("evidence_json", "{}"))
        row["reproduction"] = build_reproduction(row)
        row["remediation"] = suggest_remediation(row)
        if row["id"] in hypotheses:
            row["llm_hypothesis"] = hypotheses[row["id"]]
    return rows


def fetch_finding_hypotheses(store: MemoryStore, run_id: str) -> dict[int, dict[str, Any]]:
    rows = fetch_all(
        store,
        """
        SELECT value_json
        FROM observations
        WHERE run_id = ? AND type = 'finding_hypothesis'
        ORDER BY id DESC
        """,
        (run_id,),
    )
    hypotheses: dict[int, dict[str, Any]] = {}
    for row in rows:
        value = load_json_object(row.get("value_json"))
        finding_id = value.get("finding_id")
        if isinstance(finding_id, int) and finding_id not in hypotheses:
            hypotheses[finding_id] = value
    return hypotheses


def fetch_tool_runs(store: MemoryStore, run_id: str) -> list[dict[str, Any]]:
    rows = fetch_all(
        store,
        """
        SELECT id, tool_name, input_json, status, started_at, finished_at,
               stdout_path, stderr_path, parsed_json, error_type, retry_count
        FROM tool_runs
        WHERE run_id = ?
        ORDER BY id
        """,
        (run_id,),
    )
    for row in rows:
        row["input"] = load_json_object(row.pop("input_json", "{}"))
        row["parsed"] = load_json_object(row.pop("parsed_json", "{}"))
    return rows


def fetch_recent_observations(store: MemoryStore, run_id: str) -> list[dict[str, Any]]:
    rows = fetch_all(
        store,
        """
        SELECT source_tool, type, value_json, confidence, created_at
        FROM observations
        WHERE run_id = ?
        ORDER BY id DESC
        LIMIT 100
        """,
        (run_id,),
    )
    for row in rows:
        row["value"] = load_json_object(row.pop("value_json", "{}"))
    return rows


def fetch_parameter_summaries(store: MemoryStore, run_id: str) -> list[dict[str, Any]]:
    return fetch_all(
        store,
        """
        SELECT p.name, p.location, p.inferred_type, COUNT(*) AS count
        FROM parameters p
        JOIN endpoints e ON e.id = p.endpoint_id
        WHERE e.run_id = ?
        GROUP BY p.name, p.location, p.inferred_type
        ORDER BY count DESC, p.name
        LIMIT 80
        """,
        (run_id,),
    )


def imported_request_summaries_from_observations(observations: list[dict[str, Any]]) -> list[dict[str, Any]]:
    results = []
    for item in observations:
        if item.get("type") != "imported_http_request":
            continue
        value = observation_value(item)
        results.append(
            {
                "endpoint_id": value.get("endpoint_id"),
                "method": value.get("method"),
                "url": value.get("url"),
                "has_body": bool(value.get("body")),
                "source": "imported_http_request",
            }
        )
    return results


def build_agent_insights(observations: list[dict[str, Any]]) -> dict[str, Any]:
    reflections = [
        observation_value(item).get("reflection")
        for item in observations
        if item.get("type") == "llm_reflection"
    ]
    reflections = [item for item in reflections if isinstance(item, dict) and not is_invalid_reflection(item)]
    if not reflections:
        return {"source": "rules", "next_steps": [], "hypotheses": [], "false_positive_adjustments": []}
    latest = reflections[0]
    next_steps = extract_reflection_next_steps(latest)
    hypotheses = extract_reflection_hypotheses(latest)
    false_positive_adjustments = normalize_text_list(latest.get("false_positive_adjustments"))[:5]
    return {
        "source": "llm_reflection",
        "next_steps": next_steps[:6],
        "hypotheses": hypotheses[:6],
        "false_positive_adjustments": false_positive_adjustments,
    }


def is_invalid_reflection(reflection: dict[str, Any]) -> bool:
    text = json.dumps(reflection, ensure_ascii=False).lower()
    invalid_markers = (
        "llm reflection output was not valid json",
        "llm reflection returned a non-object value",
        "raw_output_preview",
        "continue with stored findings and conservative validation",
        "continue conservatively",
    )
    if any(marker in text for marker in invalid_markers):
        return True
    has_real_content = any(
        reflection.get(key)
        for key in ("finding_hypotheses", "hypotheses", "next_steps", "recommendation")
    )
    next_strategy = str(reflection.get("next_strategy") or "").strip().lower()
    if next_strategy and next_strategy not in {
        "finish",
        "llm reflection output was not valid json; continue with stored findings and conservative validation.",
        "llm reflection returned a non-object value; continue conservatively.",
    }:
        has_real_content = True
    return not has_real_content


def extract_reflection_next_steps(reflection: dict[str, Any]) -> list[str]:
    candidates: list[str] = []
    for key in ("next_strategy", "strategy", "recommendation", "next_steps"):
        value = reflection.get(key)
        if isinstance(value, str):
            candidates.extend(split_suggestion_text(value))
        elif isinstance(value, list):
            candidates.extend(normalize_text_list(value))
    action = reflection.get("parameters")
    if isinstance(action, dict):
        candidates.extend(split_suggestion_text(action.get("message")))
    return dedupe_strings(candidates)


def extract_reflection_hypotheses(reflection: dict[str, Any]) -> list[str]:
    raw_items = reflection.get("finding_hypotheses") or reflection.get("hypotheses") or []
    if not isinstance(raw_items, list):
        return []
    results = []
    for item in raw_items:
        if isinstance(item, str):
            results.append(item)
        elif isinstance(item, dict):
            text = item.get("hypothesis") or item.get("title") or item.get("rationale") or item.get("target")
            if text:
                results.append(str(text))
    return dedupe_strings(results)


def split_suggestion_text(value: Any) -> list[str]:
    if not isinstance(value, str):
        return []
    text = " ".join(value.split())
    if not text:
        return []
    parts = []
    for chunk in re_split_suggestions(text):
        stripped = chunk.strip(" -;；。")
        if len(stripped) >= 8:
            parts.append(stripped)
    return parts or [text]


def re_split_suggestions(text: str) -> list[str]:
    import re

    return re.split(r"(?:\d+[.、]\s*|[；;]\s*|\n+)", text)


def normalize_text_list(value: Any) -> list[str]:
    if not isinstance(value, list):
        return []
    results = []
    for item in value:
        if isinstance(item, str):
            results.extend(split_suggestion_text(item))
        elif isinstance(item, dict):
            text = item.get("summary") or item.get("message") or item.get("next_step") or item.get("hypothesis")
            if text:
                results.extend(split_suggestion_text(str(text)))
    return dedupe_strings(results)


def dedupe_strings(values: list[str]) -> list[str]:
    result = []
    seen = set()
    for value in values:
        normalized = " ".join(str(value).split())
        if not normalized or normalized in seen:
            continue
        seen.add(normalized)
        result.append(normalized)
    return result


def build_scope_section(target: dict[str, Any] | None) -> dict[str, Any]:
    if not target:
        return {}
    scope = load_json_object(target.get("scope_json"))
    return {
        "target": target,
        "mode": target.get("discovery_mode"),
        "allowed_domains": scope.get("allowed_domains", []),
        "allowed_ips": scope.get("allowed_ips", []),
        "allowed_schemes": scope.get("allowed_schemes", []),
        "allowed_ports": scope.get("allowed_ports", []),
        "candidate_assets_enabled": scope.get("candidate_assets_enabled"),
    }


def build_reproduction(finding: dict[str, Any]) -> list[str]:
    url = finding.get("url")
    evidence = finding.get("evidence") if isinstance(finding.get("evidence"), dict) else {}
    steps = []
    if url:
        steps.append(f"Request `{url}` with a standard browser or HTTP client.")
    if evidence.get("body_contains"):
        steps.append(f"Confirm response body contains: {', '.join(evidence['body_contains'])}.")
    if evidence.get("body_regex"):
        steps.append(f"Confirm response body matches regex: {', '.join(evidence['body_regex'])}.")
    if evidence.get("headers"):
        steps.append("Confirm the response headers match the evidence.")
    if evidence.get("location"):
        steps.append(f"Confirm redirect Location includes `{evidence['location']}`.")
    if not steps:
        steps.append("Review the stored evidence JSON and related tool output artifacts.")
    return steps


def suggest_remediation(finding: dict[str, Any]) -> str:
    title = str(finding.get("title", "")).lower()
    evidence = finding.get("evidence") if isinstance(finding.get("evidence"), dict) else {}
    if ".env" in title or "environment" in title:
        return "Remove environment files from the web root and rotate any exposed secrets."
    if ".git" in title or "git" in title:
        return "Block access to VCS metadata directories and remove them from deployed web roots."
    if "swagger" in title or "openapi" in title:
        return "Restrict API documentation to trusted users or internal networks."
    if "directory listing" in title:
        return "Disable directory listing and ensure indexes are not exposed."
    if "cors" in title:
        return "Use an explicit trusted origin allowlist and avoid credentialed wildcard-style CORS."
    if "redirect" in title:
        return "Validate redirect targets against a server-side allowlist."
    if "idor" in title or "horizontal authorization" in title:
        return "Enforce object-level authorization on the server for every requested resource identifier."
    if "vertical authorization" in title:
        return "Require server-side role checks for privileged routes and avoid trusting client-side navigation controls."
    if "unauthenticated api" in title:
        return "Require authentication for the API route and return only minimal unauthenticated metadata."
    if "mass assignment" in title:
        return "Bind only explicit allowlisted fields and ignore or reject privilege-bearing client parameters."
    if "javascript" in title or evidence.get("patterns"):
        return "Remove secrets from client-side JavaScript and rotate exposed credentials."
    if "missing common security headers" in title:
        return "Set common browser hardening headers such as CSP, X-Frame-Options, and X-Content-Type-Options."
    return "Review the affected endpoint, validate the evidence, and apply vendor or framework hardening guidance."


def summarize_failures(
    tool_runs: list[dict[str, Any]],
    workflow_steps: list[dict[str, Any]],
    endpoints: list[dict[str, Any]] | None = None,
    observations: list[dict[str, Any]] | None = None,
    target: dict[str, Any] | None = None,
) -> dict[str, Any]:
    promotion_index = scope_promotion_index(observations or [])
    promoted_hosts = current_allowed_hosts(target)
    stale_out_of_scope_tools: list[dict[str, Any]] = []
    failed_tools = [
        {
            "id": row.get("id"),
            "tool_name": row["tool_name"],
            "status": row["status"],
            "error_type": row.get("error_type"),
            "stderr_path": row.get("stderr_path"),
            "message": concise_failure_message(
                row.get("parsed", {}).get("message") if isinstance(row.get("parsed"), dict) else None
            ),
        }
        for row in tool_runs
        if is_current_failed_tool(row, promotion_index, promoted_hosts, stale_out_of_scope_tools)
    ]
    running_tools = [
        {
            "id": row.get("id"),
            "tool_name": row["tool_name"],
            "status": row["status"],
            "started_at": row.get("started_at"),
        }
        for row in tool_runs
        if row["status"] == "running"
    ]
    failed_steps = [
        {
            "node_name": row["node_name"],
            "status": row["status"],
            "error": load_json_object(row.get("error_json")),
        }
        for row in workflow_steps
        if row["status"] != "completed"
    ]
    limitations = []
    tool_names = {row["tool_name"] for row in tool_runs}
    if any(is_deferred_tool(row) for row in tool_runs):
        limitations.append(
            "nuclei 泛模板扫描已延期：交互式模式不再执行容易超时的 broad/tag 扫描；如需深入，请指定模板或使用 nuclei-scan 做长时间扫描。"
        )
    if stale_out_of_scope_tools:
        limitations.append(
            "候选资产加入作用域前产生的 out-of-scope 跳过记录已视为历史限制；请以 scope_promotion 之后的工具结果为准。"
        )
    if running_tools:
        limitations.append(
            f"仍有 {len(running_tools)} 个工具运行记录处于 running 状态，可能是进程仍在执行或上次会话中断导致未写入完成状态。"
        )
    if "katana" not in tool_names and "playwright_crawl" not in tool_names:
        limitations.append("本轮没有观察到外部爬虫或浏览器渲染爬取结果。")
    endpoint_urls = [str(item.get("url", "")) for item in (endpoints or [])]
    has_imported_requests = any(item.get("type") == "imported_http_request" for item in (observations or []))
    business_logic_denied = any(
        row["tool_name"] == "business_logic" and row.get("error_type") == "permission_denied"
        for row in tool_runs
    )
    second_stage_needs_auth = any(
        observation_value(item).get("needs_auth_context")
        for item in (observations or [])
        if item.get("type") == "second_stage_plan"
    )
    if (
        business_logic_denied
        or second_stage_needs_auth
        or (
            any(any(token in url.lower() for token in ("student", "teacher")) for url in endpoint_urls)
            and not any(name in tool_names for name in ("business_logic", "traffic_import"))
        )
    ):
        if has_imported_requests:
            limitations.append(
                "已导入认证流量，可做认证态与去认证态的未授权对比；如需验证跨账号 IDOR/水平越权，仍建议再提供第二个测试账号或第二份认证流量。"
            )
        else:
            limitations.append(
                "发现登录或身份相关入口，但缺少认证流量、Cookie、HAR 或 Burp 导入；因此无法可靠验证 IDOR、越权等业务逻辑漏洞。"
            )
    if second_stage_needs_auth:
        limitations.append(
            "二阶段规划识别到需要认证上下文的攻击面；提供测试账号或 Burp/HAR 流量后，可以继续深入 IDOR 与权限检查。"
        )
    if not tool_runs:
        limitations.append("本轮没有记录到工具调用。")
    return {
        "failed_tools": failed_tools,
        "running_tools": running_tools,
        "failed_workflow_steps": failed_steps,
        "limitations": limitations,
    }


def scope_promotion_index(observations: list[dict[str, Any]]) -> int | None:
    stale_ids: list[int] = []
    for item in observations:
        if item.get("type") != "scope_promotion":
            continue
        value = observation_value(item)
        for tool_run_id in value.get("stale_tool_run_ids", []):
            if isinstance(tool_run_id, int):
                stale_ids.append(tool_run_id)
    return max(stale_ids) if stale_ids else None


def is_current_failed_tool(
    row: dict[str, Any],
    promotion_index: int | None,
    promoted_hosts: set[str],
    stale_out_of_scope_tools: list[dict[str, Any]],
) -> bool:
    if row["status"] == "ok" or row["status"] == "running" or is_deferred_tool(row):
        return False
    if is_stale_out_of_scope(row, promotion_index, promoted_hosts):
        stale_out_of_scope_tools.append(row)
        return False
    return True


def is_stale_out_of_scope(
    row: dict[str, Any],
    promotion_index: int | None,
    promoted_hosts: set[str],
) -> bool:
    if row.get("error_type") != "out_of_scope":
        return False
    row_id = row.get("id")
    if promotion_index is not None and isinstance(row_id, int) and row_id <= promotion_index:
        return True
    failed_host = host_from_tool_run(row)
    return bool(failed_host and failed_host in promoted_hosts)


def current_allowed_hosts(target: dict[str, Any] | None) -> set[str]:
    if not isinstance(target, dict):
        return set()
    scope = load_json_object(target.get("scope_json"))
    hosts = set()
    for key in ("allowed_domains", "allowed_ips"):
        values = scope.get(key) if isinstance(scope.get(key), list) else []
        for value in values:
            host = str(value or "").lower().rstrip(".")
            if host:
                hosts.add(host)
    return hosts


def host_from_tool_run(row: dict[str, Any]) -> str:
    parsed = row.get("parsed") if isinstance(row.get("parsed"), dict) else {}
    input_data = row.get("input") if isinstance(row.get("input"), dict) else {}
    candidates = [
        parsed.get("message"),
        input_data.get("url"),
        input_data.get("target"),
        input_data.get("host"),
    ]
    tool_input = input_data.get("tool_input") if isinstance(input_data.get("tool_input"), dict) else {}
    candidates.extend([tool_input.get("url"), tool_input.get("target"), tool_input.get("host")])
    for value in candidates:
        host = host_from_text(str(value or ""))
        if host:
            return host
    return ""


def host_from_text(text: str) -> str:
    match = re.search(r"https?://([^/\s:]+)", text)
    if match:
        return match.group(1).lower().rstrip(".")
    if "." in text and "/" not in text and " " not in text:
        return text.split(":", 1)[0].lower().rstrip(".")
    return ""


def fetch_one(store: MemoryStore, query: str, params: tuple[Any, ...]) -> dict[str, Any] | None:
    with store.connect() as connection:
        row = connection.execute(query, params).fetchone()
    return dict(row) if row else None


def fetch_all(store: MemoryStore, query: str, params: tuple[Any, ...]) -> list[dict[str, Any]]:
    with store.connect() as connection:
        return [dict(row) for row in connection.execute(query, params).fetchall()]


def count_by(rows: list[dict[str, Any]], key: str) -> dict[str, int]:
    counts: dict[str, int] = {}
    for row in rows:
        value = str(row.get(key) if row.get(key) is not None else "unknown")
        counts[value] = counts.get(value, 0) + 1
    return dict(sorted(counts.items()))


def load_json_object(value: Any) -> dict[str, Any]:
    if isinstance(value, dict):
        return value
    if not isinstance(value, str) or not value:
        return {}
    try:
        loaded = json.loads(value)
    except json.JSONDecodeError:
        return {}
    return loaded if isinstance(loaded, dict) else {}


def observation_value(item: dict[str, Any]) -> dict[str, Any]:
    value = item.get("value")
    if isinstance(value, dict):
        return value
    return load_json_object(item.get("value_json"))


def is_deferred_tool(row: dict[str, Any]) -> bool:
    parsed = row.get("parsed") if isinstance(row.get("parsed"), dict) else {}
    message = str(parsed.get("message") or "").lower()
    return row.get("tool_name") == "nuclei" and "nuclei deferred" in message


def concise_failure_message(value: Any) -> str | None:
    if not value:
        return None
    text = str(value)
    lowered = text.lower()
    if "err_connection_reset" in lowered or "10054" in text or "connection reset" in lowered:
        return "连接被远端重置，原因未确认；已降级为轻量 HTTP 证据分析。"
    if "timeout" in lowered or "timed out" in lowered:
        return "工具执行超时；建议缩小目标范围或改用少量精确验证。"
    first_line = text.strip().splitlines()[0] if text.strip() else ""
    return first_line[:240] if first_line else None
