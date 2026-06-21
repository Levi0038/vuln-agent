from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from vuln_agent.memory import MemoryStore


def compare_runs(current_store: MemoryStore, current_run_id: str, baseline_db_path: Path) -> dict[str, Any]:
    baseline_store = MemoryStore(baseline_db_path)
    current = load_finding_keys(current_store, current_run_id)
    baseline_run_id = baseline_db_path.parent.name
    baseline = load_finding_keys(baseline_store, baseline_run_id)

    current_keys = set(current)
    baseline_keys = set(baseline)
    new_keys = current_keys - baseline_keys
    resolved_keys = baseline_keys - current_keys
    persistent_keys = current_keys & baseline_keys
    return {
        "baseline_run_id": baseline_run_id,
        "current_run_id": current_run_id,
        "new": [current[key] for key in sorted(new_keys)],
        "resolved": [baseline[key] for key in sorted(resolved_keys)],
        "persistent": [current[key] for key in sorted(persistent_keys)],
        "summary": {
            "new": len(new_keys),
            "resolved": len(resolved_keys),
            "persistent": len(persistent_keys),
            "current_total": len(current_keys),
            "baseline_total": len(baseline_keys),
        },
    }


def load_finding_keys(store: MemoryStore, run_id: str) -> dict[str, dict[str, Any]]:
    with store.connect() as connection:
        rows = connection.execute(
            """
            SELECT id, title, severity, status, url, dedup_key, evidence_hash
            FROM findings
            WHERE run_id = ?
            """,
            (run_id,),
        ).fetchall()
    findings = {}
    for row in rows:
        item = dict(row)
        key = str(
            item.get("dedup_key")
            or item.get("evidence_hash")
            or f"{item.get('title')}|{item.get('url')}"
        )
        findings[key] = item
    return findings


def find_latest_baseline_run(runs_dir: Path, current_run_id: str, target: str | None = None) -> Path | None:
    candidates = []
    for metadata_path in runs_dir.glob("*/metadata.json"):
        run_id = metadata_path.parent.name
        if run_id == current_run_id:
            continue
        try:
            metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            continue
        if target and metadata.get("target") != target:
            continue
        db_path = metadata_path.parent / "run.db"
        if db_path.exists():
            candidates.append((run_id, db_path))
    if not candidates:
        return None
    return sorted(candidates, key=lambda item: item[0])[-1][1]
