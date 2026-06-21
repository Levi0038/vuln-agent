from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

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
    failures = summarize_failures(tool_runs, workflow_steps)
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
        "artifacts": artifacts,
        "feedback": feedback,
        "failures_and_limitations": failures,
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
) -> dict[str, Any]:
    failed_tools = [
        {
            "tool_name": row["tool_name"],
            "status": row["status"],
            "error_type": row.get("error_type"),
            "stderr_path": row.get("stderr_path"),
        }
        for row in tool_runs
        if row["status"] != "ok"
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
    if "nuclei" not in tool_names:
        limitations.append("nuclei was not run in this workflow or scan.")
    if "katana" not in tool_names and "playwright_crawl" not in tool_names:
        limitations.append("External or browser-based crawling was not observed in this run.")
    if not tool_runs:
        limitations.append("No tool runs were recorded.")
    return {
        "failed_tools": failed_tools,
        "failed_workflow_steps": failed_steps,
        "limitations": limitations,
    }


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
