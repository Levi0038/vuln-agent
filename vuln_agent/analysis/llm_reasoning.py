from __future__ import annotations

import json
from typing import Any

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
    return {
        "counts": counts,
        "recent_tool_results": fetch_recent_tool_results(store, run_id),
        "attack_surface_hints": fetch_attack_surface_hints(store, run_id),
        "finding_summaries": fetch_finding_summaries(store, run_id),
        "false_positive_memory": fetch_false_positive_memory(store, run_id),
    }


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
                "message": parsed.get("message"),
            }
        )
    return results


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
