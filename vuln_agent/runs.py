from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

from vuln_agent.config import AppConfig
from vuln_agent.memory import MemoryStore


@dataclass(frozen=True)
class RunRecord:
    run_id: str
    target: str
    status: str
    created_at: str
    run_dir: Path
    config_source: str | None
    db_path: Path
    scope: dict[str, object] | None = None
    risk_policy: dict[str, object] | None = None
    rate_limit: dict[str, object] | None = None


def make_run_id(now: datetime | None = None) -> str:
    timestamp = (now or datetime.now(UTC)).strftime("%Y%m%d-%H%M%S")
    return f"{timestamp}-{uuid4().hex[:8]}"


def create_run(
    target: str,
    config: AppConfig,
    scope: dict[str, object] | None = None,
    risk_policy: dict[str, object] | None = None,
    rate_limit: dict[str, object] | None = None,
) -> RunRecord:
    created_at = datetime.now(UTC).isoformat()
    run_id = make_run_id()
    run_dir = config.runs_dir / run_id
    artifacts_dir = run_dir / "artifacts"
    artifacts_dir.mkdir(parents=True, exist_ok=False)

    record = RunRecord(
        run_id=run_id,
        target=target,
        status="initialized",
        created_at=created_at,
        run_dir=run_dir,
        config_source=str(config.source) if config.source else None,
        db_path=run_dir / "run.db",
        scope=scope,
        risk_policy=risk_policy,
        rate_limit=rate_limit,
    )

    metadata = asdict(record)
    metadata["run_dir"] = str(record.run_dir)
    metadata["db_path"] = str(record.db_path)
    write_json(run_dir / "metadata.json", metadata)

    if config.save_config_snapshot:
        write_json(run_dir / "config.snapshot.json", config.sanitized_data())

    initialize_run_database(record, config)
    return record


def load_run(run_id: str, config: AppConfig) -> dict[str, object]:
    metadata_path = config.runs_dir / run_id / "metadata.json"
    if not metadata_path.exists():
        raise FileNotFoundError(f"Run not found: {run_id}")
    with metadata_path.open("r", encoding="utf-8") as handle:
        metadata = json.load(handle)

    db_path = config.runs_dir / run_id / "run.db"
    if db_path.exists():
        store = MemoryStore(db_path)
        run = store.get_run(run_id)
        if run:
            metadata["status"] = run["status"]
            metadata["db_started_at"] = run["started_at"]
            metadata["db_finished_at"] = run["finished_at"]
    return metadata


def write_json(path: Path, value: object) -> None:
    with path.open("w", encoding="utf-8") as handle:
        json.dump(value, handle, indent=2, ensure_ascii=False)
        handle.write("\n")


def initialize_run_database(record: RunRecord, config: AppConfig) -> None:
    store = MemoryStore(record.db_path)
    store.initialize()
    store.insert_run(record, config.sanitized_data())
    if record.scope:
        store.insert_target(record)
        target = record.scope.get("target")
        if isinstance(target, dict):
            store.insert_asset(
                run_id=record.run_id,
                host=str(target.get("host", record.target)),
                source="target_input",
                scope_status="in_scope",
                port=target.get("port") if isinstance(target.get("port"), int) else None,
                scheme=target.get("scheme") if isinstance(target.get("scheme"), str) else None,
            )
