import json
from pathlib import Path
from typing import Any

from helpers import start_server
from vuln_agent.analysis.dedup import build_dedup_key, normalize_finding_url
from vuln_agent.analysis.finding import normalize_finding
from vuln_agent.analysis.verifier import verify_finding
from vuln_agent.config import load_config
from vuln_agent.memory import MemoryStore
from vuln_agent.runs import create_run
from vuln_agent.safety import RiskLevel, RiskPolicy, build_scope
from vuln_agent.tools import (
    BaseTool,
    ToolCallContext,
    ToolExecutor,
    ToolRegistry,
    ToolResult,
    ToolSpec,
    ToolStatus,
)


class DuplicateFindingTool(BaseTool):
    spec = ToolSpec(
        name="duplicate_finding",
        description="Emit duplicate findings for stage 8 tests.",
        risk_level=RiskLevel.PASSIVE,
        timeout_seconds=5,
    )

    def run(self, tool_input: dict[str, Any], context: ToolCallContext) -> ToolResult:
        url = str(tool_input["url"])
        finding = {
            "title": "Exposed .env file",
            "severity": "high",
            "confidence": "probable",
            "status": "probable",
            "url": url,
            "evidence": {
                "rule_id": "exposed-env",
                "body_contains": ["APP_KEY", "DB_PASSWORD"],
            },
        }
        return ToolResult.ok(output={"findings": [finding, dict(finding)]})


def make_store(tmp_path: Path) -> tuple[MemoryStore, str]:
    config = load_config(project_root=tmp_path)
    scope = build_scope("https://example.com", config.safety)
    record = create_run("https://example.com", config, scope=scope.to_dict())
    return MemoryStore(record.db_path), record.run_id


def test_dedup_normalizes_url_and_finding_type() -> None:
    left = {
        "title": "Exposed .env file",
        "url": "https://EXAMPLE.com:443/.env?b=2&a=1",
        "evidence": {"rule_id": "exposed-env"},
    }
    right = {
        "title": "Different title from another tool",
        "url": "https://example.com/.env?a=1&b=2",
        "evidence": {"rule_id": "exposed-env"},
    }

    assert normalize_finding_url(left["url"]) == "https://example.com/.env?a=1&b=2"
    assert build_dedup_key(left) == build_dedup_key(right)


def test_insert_finding_merges_duplicates_by_dedup_key(tmp_path: Path) -> None:
    store, run_id = make_store(tmp_path)
    first = normalize_finding(
        {
            "title": "Duplicate finding",
            "severity": "low",
            "confidence": "probable",
            "status": "probable",
            "url": "https://example.com/.env",
            "evidence": {"rule_id": "duplicate", "body_contains": ["APP_KEY"]},
        }
    )
    second = normalize_finding(
        {
            "title": "Duplicate finding",
            "severity": "high",
            "confidence": "confirmed",
            "status": "confirmed",
            "url": "https://example.com/.env",
            "evidence": {"rule_id": "duplicate", "body_contains": ["DB_PASSWORD"]},
        }
    )

    first_id = store.insert_finding(
        run_id=run_id,
        title=first.title,
        severity=first.severity,
        confidence=first.confidence,
        evidence=first.evidence,
        status=first.status,
        url=first.url,
        dedup_key=first.dedup_key,
        evidence_hash=first.evidence_hash,
    )
    second_id = store.insert_finding(
        run_id=run_id,
        title=second.title,
        severity=second.severity,
        confidence=second.confidence,
        evidence=second.evidence,
        status=second.status,
        url=second.url,
        dedup_key=second.dedup_key,
        evidence_hash=second.evidence_hash,
        verified=True,
        verification_note="verified in test",
    )

    row = store.fetch_one(
        """
        SELECT severity, confidence, status, evidence_json, verified_at, verification_note
        FROM findings
        WHERE run_id = ?
        """,
        (run_id,),
    )
    count = store.fetch_one("SELECT COUNT(*) AS count FROM findings WHERE run_id = ?", (run_id,))

    evidence = json.loads(row["evidence_json"])
    assert first_id == second_id
    assert count == {"count": 1}
    assert row["severity"] == "high"
    assert row["confidence"] == "confirmed"
    assert row["status"] == "confirmed"
    assert evidence["body_contains"] == ["APP_KEY", "DB_PASSWORD"]
    assert row["verified_at"] is not None
    assert row["verification_note"] == "verified in test"


def test_verifier_confirms_reproducible_body_evidence() -> None:
    server, target_url = start_server()
    try:
        result = verify_finding(
            {
                "title": "Exposed .env file",
                "url": f"{target_url}/.env",
                "evidence": {"body_contains": ["APP_KEY", "DB_PASSWORD"]},
            }
        )
        false_positive = verify_finding(
            {
                "title": "Exposed .env file",
                "url": f"{target_url}/.env",
                "evidence": {"body_contains": ["NOT_PRESENT"]},
            }
        )
    finally:
        server.shutdown()

    assert result.status == "confirmed"
    assert false_positive.status == "false_positive"


def test_executor_deduplicates_and_verifies_tool_findings(tmp_path: Path) -> None:
    server, target_url = start_server()
    try:
        config = load_config(project_root=tmp_path)
        scope = build_scope(target_url, config.safety)
        record = create_run(target_url, config, scope=scope.to_dict())
        store = MemoryStore(record.db_path)
        registry = ToolRegistry()
        registry.register(DuplicateFindingTool())
        executor = ToolExecutor(
            registry,
            store,
            RiskPolicy(allow_passive=True, allow_active=True, allow_intrusive=False),
        )
        context = ToolCallContext(
            run_id=record.run_id,
            run_dir=record.run_dir,
            scope=scope,
            approved=True,
        )

        execution = executor.execute("duplicate_finding", {"url": f"{target_url}/.env"}, context)

        row = store.fetch_one(
            """
            SELECT status, confidence, verified_at, dedup_key, evidence_hash
            FROM findings
            WHERE run_id = ?
            """,
            (record.run_id,),
        )
        count = store.fetch_one(
            "SELECT COUNT(*) AS count FROM findings WHERE run_id = ?",
            (record.run_id,),
        )
    finally:
        server.shutdown()

    assert execution.result.status == ToolStatus.OK
    assert count == {"count": 1}
    assert row["status"] == "confirmed"
    assert row["confidence"] == "confirmed"
    assert row["verified_at"] is not None
    assert row["dedup_key"]
    assert row["evidence_hash"]
