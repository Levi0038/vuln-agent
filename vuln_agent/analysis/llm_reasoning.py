from __future__ import annotations

import json
from typing import Any

from vuln_agent.analysis.feature_map import build_feature_map
from vuln_agent.analysis.semantic_hints import build_semantic_hints_from_observations
from vuln_agent.memory import MemoryStore


def build_llm_safe_context(store: MemoryStore, run_id: str) -> dict[str, Any]:
    counts = {}
    for table in ("assets", "endpoints", "parameters", "findings", "tool_runs", "observations"):
        if table == "parameters":
            row = store.fetch_one(
                """
                SELECT COUNT(*) AS count
                FROM parameters p
                JOIN endpoints e ON e.id = p.endpoint_id
                WHERE e.run_id = ?
                """,
                (run_id,),
            )
        else:
            row = store.fetch_one(f"SELECT COUNT(*) AS count FROM {table} WHERE run_id = ?", (run_id,))
        counts[table] = int(row["count"] if row else 0)
    context = {
        "counts": counts,
        "recent_tool_results": fetch_recent_tool_results(store, run_id),
        "attack_surface_hints": fetch_attack_surface_hints(store, run_id),
        "asset_hints": fetch_asset_hints(store, run_id),
        "finding_summaries": fetch_finding_summaries(store, run_id),
        "false_positive_memory": fetch_false_positive_memory(store, run_id),
        "imported_requests": fetch_imported_request_summaries(store, run_id),
        "semantic_hints": fetch_semantic_hints(store, run_id),
    }
    context["feature_map"] = build_feature_map(context)
    return context


def build_tool_catalog(registry: Any) -> list[dict[str, Any]]:
    return [
        {
            "name": tool.spec.name,
            "risk_level": tool.spec.risk_level.value,
            "requires_approval": tool.spec.requires_approval,
            "active_target_required": tool.spec.active_target_required,
            "description": tool.spec.description,
        }
        for tool in registry.list()
        if tool.spec.risk_level.value != "intrusive"
    ]


def compress_tool_execution(tool_name: str, parsed_result: dict[str, Any]) -> dict[str, Any]:
    output = parsed_result.get("output") if isinstance(parsed_result.get("output"), dict) else {}
    endpoints = [item for item in output.get("endpoints", []) if isinstance(item, dict)]
    parameters = [item for item in output.get("parameters", []) if isinstance(item, dict)]
    findings = [item for item in output.get("findings", []) if isinstance(item, dict)]
    observations = [item for item in output.get("observations", []) if isinstance(item, dict)]
    errors = [item for item in output.get("errors", []) if isinstance(item, dict)]
    endpoint_urls = [str(item.get("url") or "") for item in endpoints if item.get("url")]
    output_summary = output.get("summary") if isinstance(output.get("summary"), dict) else {}
    summary = {
        "tool": tool_name,
        "status": parsed_result.get("status"),
        "message": parsed_result.get("message"),
        "counts": {
            "endpoints": len(endpoints),
            "parameters": len(parameters),
            "findings": len(findings),
            "observations": len(observations),
        },
        "sample_endpoints": endpoint_urls[:10],
        "finding_titles": [str(item.get("title") or "") for item in findings[:10] if item.get("title")],
        "security_hints": infer_security_hints(endpoint_urls, findings, observations),
    }
    if output_summary.get("research_patterns"):
        summary["research_patterns"] = output_summary["research_patterns"]
    payload_probe_results = extract_payload_probe_results(tool_name, observations)
    if payload_probe_results:
        summary["payload_probe_results"] = payload_probe_results
    payload_probe_errors = extract_payload_probe_errors(tool_name, errors)
    if payload_probe_errors:
        summary["payload_probe_errors"] = payload_probe_errors
    return summary


def extract_payload_probe_results(
    tool_name: str,
    observations: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    if tool_name != "llm_payload_probe":
        return []
    results = []
    for item in observations[:10]:
        if item.get("type") != "llm_payload_probe_result":
            continue
        value = item.get("value") if isinstance(item.get("value"), dict) else {}
        results.append(
            {
                "vulnerability_type": value.get("vulnerability_type"),
                "url": value.get("url"),
                "parameter": value.get("parameter"),
                "payload": value.get("payload"),
                "expected_observation": value.get("expected_observation"),
                "baseline_status": value.get("baseline_status"),
                "test_status": value.get("test_status"),
                "status_changed": value.get("status_changed"),
                "body_length_delta": value.get("body_length_delta"),
                "payload_reflected_raw": value.get("payload_reflected_raw"),
                "payload_reflected_after_html_decode": value.get("payload_reflected_after_html_decode"),
                "reflection_context": value.get("reflection_context"),
                "finding_status": value.get("finding_status"),
                "severity": value.get("severity"),
                "response_excerpt": compact_text(value.get("response_excerpt"), 220),
                "summary": value.get("summary"),
            }
        )
    return results


def compact_text(value: Any, max_length: int) -> str:
    text = " ".join(str(value or "").split())
    if len(text) <= max_length:
        return text
    return text[: max_length - 1] + "…"


def extract_payload_probe_errors(
    tool_name: str,
    errors: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    if tool_name != "llm_payload_probe":
        return []
    results = []
    for item in errors[:10]:
        probe = item.get("probe") if isinstance(item.get("probe"), dict) else {}
        results.append(
            {
                "url": item.get("test_url") or probe.get("url"),
                "parameter": probe.get("parameter"),
                "method": probe.get("method"),
                "vulnerability_type": probe.get("vulnerability_type"),
                "error": compact_text(item.get("error"), 220),
            }
        )
    return results


def derive_reasoning_cues(
    safe_context: dict[str, Any],
    intent_hints: dict[str, Any],
) -> dict[str, Any]:
    counts = safe_context.get("counts") if isinstance(safe_context.get("counts"), dict) else {}
    hints = safe_context.get("attack_surface_hints") if isinstance(safe_context.get("attack_surface_hints"), dict) else {}
    endpoints = [
        str(item.get("url") or "")
        for item in hints.get("recent_endpoints", [])
        if isinstance(item, dict)
    ]
    asset_hints = safe_context.get("asset_hints") if isinstance(safe_context.get("asset_hints"), dict) else {}
    candidate_assets = asset_hints.get("candidate_assets") if isinstance(asset_hints.get("candidate_assets"), list) else []
    feature_map = safe_context.get("feature_map") if isinstance(safe_context.get("feature_map"), list) else []
    findings = safe_context.get("finding_summaries")
    finding_items = findings if isinstance(findings, list) else []
    tool_results = safe_context.get("recent_tool_results")
    recent_tools = tool_results if isinstance(tool_results, list) else []
    failed_tools = [
        item
        for item in recent_tools
        if isinstance(item, dict) and item.get("status") not in {None, "ok"}
    ]
    cues = []
    if intent_hints.get("wants_vulnerability_hunt"):
        cues.append("用户目标是漏洞挖掘，优先根据证据选择验证工具，而不是固定跑完整流程。")
    if intent_hints.get("has_spa_fragment"):
        cues.append("目标包含 SPA hash 路由，优先使用浏览器爬取并保留原始 spa_url。")
    if int(counts.get("endpoints", 0) or 0) == 0:
        cues.append("当前 endpoint 为空，应先建立攻击面，例如 web_probe/site_crawl/playwright_crawl。")
    if int(counts.get("assets", 0) or 0) <= 2 and not any(item.get("tool") == "asset_discovery" for item in recent_tools if isinstance(item, dict)):
        cues.append("当前资产面较窄；如果目标是域名，应考虑 asset_discovery 查询子域名和测绘平台候选资产。")
    if candidate_assets:
        cues.append("已发现 candidate 资产；不要直接主动测试，应先让用户筛选或只做被动验证。")
    if feature_map:
        names = "、".join(str(item.get("name") or "") for item in feature_map[:6] if isinstance(item, dict))
        cues.append(f"已建立功能点地图：{names}；下一步应围绕具体功能点设计实验，而不是按漏洞模板泛扫。")
    if endpoints and any(any(token in url.lower() for token in ("login", "auth", "student", "teacher")) for url in endpoints):
        cues.append("已发现登录或身份相关入口，下一步应考虑认证上下文、Burp/HAR 导入或权限类验证。")
    if endpoints and any("upload" in url.lower() for url in endpoints):
        cues.append("已发现上传入口，下一步应考虑文件上传低风险验证。")
    if endpoints and any("/api/" in url.lower() or "graphql" in url.lower() for url in endpoints):
        cues.append("已发现 API/GraphQL 攻击面，下一步应考虑未授权、IDOR、Mass Assignment 或 GraphQL 检测。")
    if finding_items:
        cues.append("已有 finding，下一步应 reflect 生成可验证假设，或使用 llm_payload_probe 让 LLM 自行设计低风险 payload 复核高价值 finding。")
    if any(
        isinstance(item, dict)
        and any(token in str(item.get("title", "")).lower() for token in ("xss", "sql", "xxe", "ssrf", "redirect"))
        for item in finding_items
    ):
        cues.append("存在注入/反射/重定向类疑似漏洞；优先调用 llm_payload_probe，而不是重复爬取或选择会跳过的 nuclei 泛扫。")
    if failed_tools:
        cues.append("存在失败工具，下一步应换工具、降级策略，或在报告中说明限制。")
    return {
        "cues": cues,
        "recommended_loop": "hypothesis -> targeted_tool -> reflection -> adjust",
        "avoid": ["blind_full_workflow_repetition", "repeating_same_tool_without_new_evidence", "choosing_nuclei_when_it_will_be_deferred"],
    }


def infer_security_hints(
    endpoint_urls: list[str],
    findings: list[dict[str, Any]],
    observations: list[dict[str, Any]],
) -> list[str]:
    hints = []
    lowered_urls = [url.lower() for url in endpoint_urls]
    if any(any(token in url for token in ("login", "auth", "student", "teacher")) for url in lowered_urls):
        hints.append("identity_or_login_surface")
    if any("upload" in url for url in lowered_urls):
        hints.append("upload_surface")
    if any("/api/" in url or "graphql" in url for url in lowered_urls):
        hints.append("api_or_graphql_surface")
    if findings:
        hints.append("findings_need_verification")
    if any(str(item.get("type") or "").lower() == "javascript_api_summary" for item in observations):
        hints.append("javascript_api_extraction_available")
    return hints


def finding_hypothesis_from_row(row: dict[str, Any]) -> dict[str, Any]:
    evidence = load_json(row.get("evidence_json"))
    title = str(row.get("title") or "")
    url = str(row.get("url") or "")
    return {
        "finding_id": row.get("id"),
        "hypothesis": f"{title} 可能影响 {url or '相关端点'}，需要用最小化请求复核证据是否稳定。",
        "verification_steps": build_verification_steps(title, url, evidence),
        "evidence_keys": sorted(evidence)[:20],
    }


def persist_llm_finding_hypotheses(store: MemoryStore, run_id: str) -> int:
    rows = fetch_all(
        store,
        """
        SELECT id, title, severity, status, url, evidence_json
        FROM findings
        WHERE run_id = ?
        ORDER BY id
        LIMIT 100
        """,
        (run_id,),
    )
    count = 0
    for row in rows:
        value = finding_hypothesis_from_row(row)
        store.insert_observation(
            run_id=run_id,
            source_tool="agent_reasoning",
            observation_type="finding_hypothesis",
            value=value,
            confidence=0.8,
        )
        count += 1
    return count


def persist_reflection_finding_hypotheses(
    store: MemoryStore,
    run_id: str,
    reflection: dict[str, Any],
) -> int:
    raw_items = reflection.get("finding_hypotheses") or reflection.get("hypotheses") or []
    if not isinstance(raw_items, list):
        return 0
    count = 0
    for item in raw_items:
        if not isinstance(item, dict):
            continue
        finding_id = item.get("finding_id")
        if not isinstance(finding_id, int):
            continue
        value = {
            "finding_id": finding_id,
            "hypothesis": str(item.get("hypothesis") or item.get("target") or ""),
            "verification_steps": [
                str(step)
                for step in item.get("verification_steps", item.get("steps", []))
                if step
            ],
            "llm_generated": True,
            "next_strategy": item.get("next_strategy"),
        }
        store.insert_observation(
            run_id=run_id,
            source_tool="agent_reasoning",
            observation_type="finding_hypothesis",
            value=value,
            confidence=0.9,
        )
        count += 1
    return count


def fetch_recent_tool_results(store: MemoryStore, run_id: str) -> list[dict[str, Any]]:
    rows = fetch_all(
        store,
        """
        SELECT id, tool_name, status, error_type, parsed_json
        FROM tool_runs
        WHERE run_id = ?
        ORDER BY id DESC
        LIMIT 12
        """,
        (run_id,),
    )
    results = []
    for row in rows:
        parsed = load_json(row.get("parsed_json"))
        output = parsed.get("output") if isinstance(parsed.get("output"), dict) else {}
        results.append(
            {
                "id": row["id"],
                "tool": row["tool_name"],
                "status": row["status"],
                "error_type": row.get("error_type"),
                "output_counts": {
                    key: len(value)
                    for key, value in output.items()
                    if isinstance(value, list)
                },
                "message": normalize_tool_message(parsed.get("message")),
            }
        )
    return results


def normalize_tool_message(value: Any) -> str | None:
    if not value:
        return None
    text = str(value)
    lowered = text.lower()
    if "err_connection_reset" in lowered or "10054" in text or "connection reset" in lowered:
        return "连接被远端重置，原因未确认；可能是服务异常、过滤策略或网络中断。"
    if "timeout" in lowered or "timed out" in lowered:
        return "请求超时，原因未确认；建议缩小目标、降低并发或改用轻量请求。"
    return text[:300]


def fetch_attack_surface_hints(store: MemoryStore, run_id: str) -> dict[str, Any]:
    parameter_rows = fetch_all(
        store,
        """
        SELECT p.name, p.location, p.inferred_type, COUNT(*) AS count
        FROM parameters p
        JOIN endpoints e ON e.id = p.endpoint_id
        WHERE e.run_id = ?
        GROUP BY p.name, p.location, p.inferred_type
        ORDER BY count DESC, p.name
        LIMIT 40
        """,
        (run_id,),
    )
    endpoint_rows = fetch_all(
        store,
        """
        SELECT method, url, source
        FROM endpoints
        WHERE run_id = ?
        ORDER BY id DESC
        LIMIT 40
        """,
        (run_id,),
    )
    return {"parameters": parameter_rows, "recent_endpoints": endpoint_rows}


def fetch_asset_hints(store: MemoryStore, run_id: str) -> dict[str, Any]:
    candidate_rows = fetch_all(
        store,
        """
        SELECT id, host, ip, port, scheme, source
        FROM assets
        WHERE run_id = ? AND scope_status = 'candidate'
        ORDER BY id DESC
        LIMIT 30
        """,
        (run_id,),
    )
    in_scope_rows = fetch_all(
        store,
        """
        SELECT id, host, ip, port, scheme, source
        FROM assets
        WHERE run_id = ? AND scope_status = 'in_scope'
        ORDER BY id DESC
        LIMIT 30
        """,
        (run_id,),
    )
    return {"candidate_assets": candidate_rows, "in_scope_assets": in_scope_rows}


def fetch_finding_summaries(store: MemoryStore, run_id: str) -> list[dict[str, Any]]:
    return fetch_all(
        store,
        """
        SELECT id, title, severity, status, url
        FROM findings
        WHERE run_id = ?
        ORDER BY id DESC
        LIMIT 20
        """,
        (run_id,),
    )


def fetch_false_positive_memory(store: MemoryStore, run_id: str) -> list[dict[str, Any]]:
    return fetch_all(
        store,
        """
        SELECT dedup_key, evidence_hash, note, created_at
        FROM finding_feedback
        WHERE run_id = ? AND verdict = 'false_positive'
        ORDER BY id DESC
        LIMIT 20
        """,
        (run_id,),
    )


def fetch_imported_request_summaries(store: MemoryStore, run_id: str) -> list[dict[str, Any]]:
    rows = fetch_all(
        store,
        """
        SELECT value_json
        FROM observations
        WHERE run_id = ? AND type = 'imported_http_request'
        ORDER BY id DESC
        LIMIT 40
        """,
        (run_id,),
    )
    summaries = []
    for row in rows:
        value = load_json(row.get("value_json"))
        headers = value.get("headers") if isinstance(value.get("headers"), dict) else {}
        summaries.append(
            {
                "endpoint_id": value.get("endpoint_id"),
                "method": value.get("method"),
                "url": value.get("url"),
                "has_cookie": any(str(name).lower() == "cookie" for name in headers),
                "has_authorization": any(str(name).lower() == "authorization" for name in headers),
                "has_body": bool(value.get("body")),
                "source": "imported_http_request",
            }
        )
    return summaries


def fetch_semantic_hints(store: MemoryStore, run_id: str) -> dict[str, Any]:
    rows = fetch_all(
        store,
        """
        SELECT source_tool, type, value_json, confidence
        FROM observations
        WHERE run_id = ?
        ORDER BY id DESC
        LIMIT 100
        """,
        (run_id,),
    )
    observations = []
    for row in rows:
        observations.append(
            {
                "source_tool": row.get("source_tool"),
                "type": row.get("type"),
                "value": load_json(row.get("value_json")),
                "confidence": row.get("confidence"),
            }
        )
    return build_semantic_hints_from_observations(observations)


def build_verification_steps(title: str, url: str, evidence: dict[str, Any]) -> list[str]:
    steps = []
    if url:
        steps.append(f"对 {url} 发送与证据相同的最小化请求。")
    if "parameter" in evidence:
        steps.append(f"只修改参数 {evidence['parameter']}，观察状态码、Location 或响应体差异。")
    if "headers" in evidence:
        steps.append("复核响应头是否稳定包含证据中的安全相关字段。")
    if "payload" in evidence or "marker" in evidence:
        steps.append("替换为新的随机 marker，确认问题不是静态页面误报。")
    if not steps:
        steps.append("复核 finding evidence_json 和相关 tool_run artifact。")
    steps.append("如果复核失败，将该 finding 标记为 false_positive，后续规划会降低类似证据权重。")
    return steps


def fetch_all(store: MemoryStore, query: str, params: tuple[Any, ...]) -> list[dict[str, Any]]:
    with store.connect() as connection:
        return [dict(row) for row in connection.execute(query, params).fetchall()]


def load_json(value: Any) -> dict[str, Any]:
    if isinstance(value, dict):
        return value
    if not isinstance(value, str) or not value:
        return {}
    try:
        loaded = json.loads(value)
    except json.JSONDecodeError:
        return {}
    return loaded if isinstance(loaded, dict) else {}
