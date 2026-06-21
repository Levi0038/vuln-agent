from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import TYPE_CHECKING, Any

from vuln_agent.analysis.confidence import merge_confidence, merge_severity, stronger_state
from vuln_agent.memory.schema import SCHEMA_SQL, SCHEMA_VERSION

if TYPE_CHECKING:
    from vuln_agent.runs import RunRecord


class MemoryStore:
    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path

    def initialize(self) -> None:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as connection:
            connection.executescript(SCHEMA_SQL)
            migrate_schema(connection)
            version = connection.execute("SELECT COUNT(*) FROM schema_info").fetchone()[0]
            if version == 0:
                connection.execute(
                    "INSERT INTO schema_info(version) VALUES (?)",
                    (SCHEMA_VERSION,),
                )
            else:
                connection.execute(
                    """
                    UPDATE schema_info
                    SET version = ?, applied_at = CURRENT_TIMESTAMP
                    """,
                    (SCHEMA_VERSION,),
                )
            connection.commit()

    def connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.db_path)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        return connection

    def insert_run(self, record: "RunRecord", config_json: dict[str, Any]) -> None:
        metadata = record_to_metadata(record)
        with self.connect() as connection:
            connection.execute(
                """
                INSERT INTO runs(id, target, status, started_at, config_json, metadata_json)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    record.run_id,
                    record.target,
                    record.status,
                    record.created_at,
                    dump_json(config_json),
                    dump_json(metadata),
                ),
            )
            connection.commit()

    def get_run(self, run_id: str) -> dict[str, Any] | None:
        return self.fetch_one(
            """
            SELECT id, target, status, started_at, finished_at, config_json, metadata_json
            FROM runs
            WHERE id = ?
            """,
            (run_id,),
        )

    def find_run_dir_for_run_id(self, run_id: str) -> Path | None:
        run = self.get_run(run_id)
        if not run:
            return None
        metadata = json.loads(run["metadata_json"])
        run_dir = metadata.get("run_dir")
        return Path(run_dir) if isinstance(run_dir, str) else None

    def update_run_status(self, run_id: str, status: str, finished: bool = False) -> None:
        with self.connect() as connection:
            if finished:
                connection.execute(
                    """
                    UPDATE runs
                    SET status = ?, finished_at = CURRENT_TIMESTAMP
                    WHERE id = ?
                    """,
                    (status, run_id),
                )
            else:
                connection.execute(
                    "UPDATE runs SET status = ? WHERE id = ?",
                    (status, run_id),
                )
            connection.commit()

    def insert_target(self, record: "RunRecord") -> int:
        if not record.scope:
            raise ValueError("RunRecord.scope is required to insert target.")
        target = record.scope.get("target")
        if not isinstance(target, dict):
            raise ValueError("RunRecord.scope['target'] must be a mapping.")

        with self.connect() as connection:
            cursor = connection.execute(
                """
                INSERT INTO targets(
                    run_id, raw_input, normalized_target, kind, host, scheme, port,
                    discovery_mode, scope_json
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record.run_id,
                    str(target.get("raw", "")),
                    str(target.get("normalized", record.target)),
                    str(target.get("kind", "")),
                    str(target.get("host", "")),
                    target.get("scheme"),
                    target.get("port"),
                    str(record.scope.get("mode", "broad")),
                    dump_json(record.scope),
                ),
            )
            connection.commit()
            return int(cursor.lastrowid)

    def insert_asset(
        self,
        run_id: str,
        host: str,
        source: str,
        scope_status: str = "candidate",
        ip: str | None = None,
        port: int | None = None,
        scheme: str | None = None,
        service: str | None = None,
        title: str | None = None,
        tech: dict[str, Any] | None = None,
    ) -> int:
        with self.connect() as connection:
            cursor = connection.execute(
                """
                INSERT INTO assets(
                    run_id, host, ip, port, scheme, service, title, tech_json,
                    scope_status, source
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run_id,
                    host,
                    ip,
                    port,
                    scheme,
                    service,
                    title,
                    dump_json(tech or {}),
                    scope_status,
                    source,
                ),
            )
            connection.commit()
            return int(cursor.lastrowid)

    def update_asset_scope_status(self, asset_id: int, scope_status: str) -> None:
        if scope_status not in {"candidate", "in_scope", "out_of_scope"}:
            raise ValueError("scope_status must be candidate, in_scope, or out_of_scope.")
        with self.connect() as connection:
            cursor = connection.execute(
                """
                UPDATE assets
                SET scope_status = ?, last_seen_at = CURRENT_TIMESTAMP
                WHERE id = ?
                """,
                (scope_status, asset_id),
            )
            if cursor.rowcount == 0:
                raise ValueError(f"Asset not found: {asset_id}")
            connection.commit()

    def update_asset_scope_status_for_run(
        self,
        run_id: str,
        asset_id: int,
        scope_status: str,
    ) -> None:
        if scope_status not in {"candidate", "in_scope", "out_of_scope"}:
            raise ValueError("scope_status must be candidate, in_scope, or out_of_scope.")
        with self.connect() as connection:
            cursor = connection.execute(
                """
                UPDATE assets
                SET scope_status = ?, last_seen_at = CURRENT_TIMESTAMP
                WHERE id = ? AND run_id = ?
                """,
                (scope_status, asset_id, run_id),
            )
            if cursor.rowcount == 0:
                raise ValueError(f"Asset not found for run {run_id}: {asset_id}")
            connection.commit()

    def insert_endpoint(
        self,
        run_id: str,
        url: str,
        source: str,
        method: str = "GET",
        asset_id: int | None = None,
        status_code: int | None = None,
    ) -> int:
        with self.connect() as connection:
            cursor = connection.execute(
                """
                INSERT INTO endpoints(run_id, asset_id, method, url, status_code, source)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (run_id, asset_id, method.upper(), url, status_code, source),
            )
            connection.commit()
            return int(cursor.lastrowid)

    def insert_parameter(
        self,
        endpoint_id: int,
        name: str,
        location: str,
        sample_value: str | None = None,
        inferred_type: str | None = None,
    ) -> int:
        with self.connect() as connection:
            cursor = connection.execute(
                """
                INSERT INTO parameters(endpoint_id, name, location, sample_value, inferred_type)
                VALUES (?, ?, ?, ?, ?)
                """,
                (endpoint_id, name, location, sample_value, inferred_type),
            )
            connection.commit()
            return int(cursor.lastrowid)

    def insert_tool_run(
        self,
        run_id: str,
        tool_name: str,
        input_json: dict[str, Any],
        status: str,
        stdout_path: str | None = None,
        stderr_path: str | None = None,
        parsed_json: dict[str, Any] | None = None,
        error_type: str | None = None,
        retry_count: int = 0,
    ) -> int:
        with self.connect() as connection:
            cursor = connection.execute(
                """
                INSERT INTO tool_runs(
                    run_id, tool_name, input_json, status, stdout_path, stderr_path,
                    parsed_json, error_type, retry_count
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run_id,
                    tool_name,
                    dump_json(input_json),
                    status,
                    stdout_path,
                    stderr_path,
                    dump_json(parsed_json) if parsed_json is not None else None,
                    error_type,
                    retry_count,
                ),
            )
            connection.commit()
            return int(cursor.lastrowid)

    def start_tool_run(
        self,
        run_id: str,
        tool_name: str,
        input_json: dict[str, Any],
        retry_count: int = 0,
    ) -> int:
        return self.insert_tool_run(
            run_id=run_id,
            tool_name=tool_name,
            input_json=input_json,
            status="running",
            retry_count=retry_count,
        )

    def finish_tool_run(
        self,
        tool_run_id: int,
        status: str,
        stdout_path: str | None = None,
        stderr_path: str | None = None,
        parsed_json: dict[str, Any] | None = None,
        error_type: str | None = None,
    ) -> None:
        with self.connect() as connection:
            cursor = connection.execute(
                """
                UPDATE tool_runs
                SET status = ?,
                    finished_at = CURRENT_TIMESTAMP,
                    stdout_path = ?,
                    stderr_path = ?,
                    parsed_json = ?,
                    error_type = ?
                WHERE id = ?
                """,
                (
                    status,
                    stdout_path,
                    stderr_path,
                    dump_json(parsed_json) if parsed_json is not None else None,
                    error_type,
                    tool_run_id,
                ),
            )
            if cursor.rowcount == 0:
                raise ValueError(f"Tool run not found: {tool_run_id}")
            connection.commit()

    def insert_observation(
        self,
        run_id: str,
        source_tool: str,
        observation_type: str,
        value: dict[str, Any],
        confidence: float,
    ) -> int:
        with self.connect() as connection:
            cursor = connection.execute(
                """
                INSERT INTO observations(run_id, source_tool, type, value_json, confidence)
                VALUES (?, ?, ?, ?, ?)
                """,
                (run_id, source_tool, observation_type, dump_json(value), confidence),
            )
            connection.commit()
            return int(cursor.lastrowid)

    def insert_finding(
        self,
        run_id: str,
        title: str,
        severity: str,
        confidence: str,
        evidence: dict[str, Any],
        status: str,
        url: str | None = None,
        endpoint_id: int | None = None,
        tool_run_id: int | None = None,
        dedup_key: str | None = None,
        evidence_hash: str | None = None,
        verification_note: str | None = None,
        verified: bool = False,
    ) -> int:
        with self.connect() as connection:
            existing = find_existing_finding(connection, run_id, dedup_key, evidence_hash)
            verified_at = "CURRENT_TIMESTAMP" if verified else "NULL"
            if existing is not None:
                merged_evidence = merge_json_dicts(load_json(existing["evidence_json"]), evidence)
                merged_status = stronger_state(existing["status"], status)
                merged_confidence = merge_confidence(existing["confidence"], confidence)
                merged_severity = merge_severity(existing["severity"], severity)
                cursor = connection.execute(
                    f"""
                    UPDATE findings
                    SET endpoint_id = COALESCE(?, endpoint_id),
                        tool_run_id = COALESCE(?, tool_run_id),
                        title = ?,
                        severity = ?,
                        confidence = ?,
                        url = COALESCE(?, url),
                        evidence_json = ?,
                        status = ?,
                        dedup_key = COALESCE(?, dedup_key),
                        evidence_hash = COALESCE(?, evidence_hash),
                        verified_at = CASE WHEN ? THEN {verified_at} ELSE verified_at END,
                        verification_note = COALESCE(?, verification_note)
                    WHERE id = ?
                    """,
                    (
                        endpoint_id,
                        tool_run_id,
                        title,
                        merged_severity,
                        merged_confidence,
                        url,
                        dump_json(merged_evidence),
                        merged_status,
                        dedup_key,
                        evidence_hash,
                        1 if verified else 0,
                        verification_note,
                        existing["id"],
                    ),
                )
                if cursor.rowcount == 0:
                    raise ValueError(f"Finding not found: {existing['id']}")
                connection.commit()
                return int(existing["id"])

            cursor = connection.execute(
                f"""
                INSERT INTO findings(
                    run_id, endpoint_id, tool_run_id, title, severity, confidence,
                    url, evidence_json, status, dedup_key, evidence_hash,
                    verified_at, verification_note
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, {verified_at}, ?)
                """,
                (
                    run_id,
                    endpoint_id,
                    tool_run_id,
                    title,
                    severity,
                    confidence,
                    url,
                    dump_json(evidence),
                    status,
                    dedup_key,
                    evidence_hash,
                    verification_note,
                ),
            )
            connection.commit()
            return int(cursor.lastrowid)

    def start_workflow_step(
        self,
        run_id: str,
        node_name: str,
        input_json: dict[str, Any] | None = None,
    ) -> int:
        with self.connect() as connection:
            cursor = connection.execute(
                """
                INSERT INTO workflow_steps(run_id, node_name, status, input_json)
                VALUES (?, ?, ?, ?)
                """,
                (run_id, node_name, "running", dump_json(input_json or {})),
            )
            connection.commit()
            return int(cursor.lastrowid)

    def finish_workflow_step(
        self,
        step_id: int,
        status: str,
        output_json: dict[str, Any] | None = None,
        error_json: dict[str, Any] | None = None,
    ) -> None:
        with self.connect() as connection:
            cursor = connection.execute(
                """
                UPDATE workflow_steps
                SET status = ?,
                    finished_at = CURRENT_TIMESTAMP,
                    output_json = ?,
                    error_json = ?
                WHERE id = ?
                """,
                (
                    status,
                    dump_json(output_json) if output_json is not None else None,
                    dump_json(error_json) if error_json is not None else None,
                    step_id,
                ),
            )
            if cursor.rowcount == 0:
                raise ValueError(f"Workflow step not found: {step_id}")
            connection.commit()

    def latest_workflow_step(self, run_id: str) -> dict[str, Any] | None:
        return self.fetch_one(
            """
            SELECT id, node_name, status, started_at, finished_at, output_json, error_json
            FROM workflow_steps
            WHERE run_id = ?
            ORDER BY id DESC
            LIMIT 1
            """,
            (run_id,),
        )

    def workflow_step_completed(self, run_id: str, node_name: str) -> bool:
        row = self.fetch_one(
            """
            SELECT id
            FROM workflow_steps
            WHERE run_id = ? AND node_name = ? AND status = 'completed'
            ORDER BY id DESC
            LIMIT 1
            """,
            (run_id, node_name),
        )
        return row is not None

    def list_workflow_steps(self, run_id: str) -> list[dict[str, Any]]:
        with self.connect() as connection:
            return [
                dict(row)
                for row in connection.execute(
                    """
                    SELECT id, node_name, status, started_at, finished_at, output_json, error_json
                    FROM workflow_steps
                    WHERE run_id = ?
                    ORDER BY id
                    """,
                    (run_id,),
                ).fetchall()
            ]
            return int(cursor.lastrowid)

    def insert_artifact(
        self,
        run_id: str,
        artifact_type: str,
        path: str,
        description: str | None = None,
        endpoint_id: int | None = None,
        tool_run_id: int | None = None,
        finding_id: int | None = None,
    ) -> int:
        with self.connect() as connection:
            cursor = connection.execute(
                """
                INSERT INTO artifacts(
                    run_id, endpoint_id, tool_run_id, finding_id, type, path, description
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run_id,
                    endpoint_id,
                    tool_run_id,
                    finding_id,
                    artifact_type,
                    path,
                    description,
                ),
            )
            connection.commit()
            return int(cursor.lastrowid)

    def insert_finding_feedback(
        self,
        run_id: str,
        finding_id: int,
        verdict: str,
        note: str | None = None,
    ) -> int:
        if verdict not in {"accepted", "false_positive", "needs_review"}:
            raise ValueError("verdict must be accepted, false_positive, or needs_review.")
        with self.connect() as connection:
            finding = connection.execute(
                """
                SELECT dedup_key, evidence_hash
                FROM findings
                WHERE id = ? AND run_id = ?
                """,
                (finding_id, run_id),
            ).fetchone()
            if finding is None:
                raise ValueError(f"Finding not found for run {run_id}: {finding_id}")
            cursor = connection.execute(
                """
                INSERT INTO finding_feedback(
                    run_id, finding_id, dedup_key, evidence_hash, verdict, note
                )
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    run_id,
                    finding_id,
                    finding["dedup_key"],
                    finding["evidence_hash"],
                    verdict,
                    note,
                ),
            )
            if verdict == "false_positive":
                connection.execute(
                    """
                    UPDATE findings
                    SET status = 'false_positive',
                        confidence = 'false_positive',
                        verification_note = COALESCE(?, verification_note)
                    WHERE id = ? AND run_id = ?
                    """,
                    (note, finding_id, run_id),
                )
            connection.commit()
            return int(cursor.lastrowid)

    def list_finding_feedback(self, run_id: str) -> list[dict[str, Any]]:
        with self.connect() as connection:
            return [
                dict(row)
                for row in connection.execute(
                    """
                    SELECT id, finding_id, dedup_key, evidence_hash, verdict, note, created_at
                    FROM finding_feedback
                    WHERE run_id = ?
                    ORDER BY id
                    """,
                    (run_id,),
                ).fetchall()
            ]

    def fetch_one(self, query: str, params: tuple[Any, ...] = ()) -> dict[str, Any] | None:
        with self.connect() as connection:
            row = connection.execute(query, params).fetchone()
        return dict(row) if row else None


def dump_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True)


def migrate_schema(connection: sqlite3.Connection) -> None:
    add_columns(
        connection,
        "findings",
        {
            "endpoint_id": "INTEGER",
            "tool_run_id": "INTEGER",
            "dedup_key": "TEXT",
            "evidence_hash": "TEXT",
            "verified_at": "TEXT",
            "verification_note": "TEXT",
        },
    )
    add_columns(
        connection,
        "artifacts",
        {
            "endpoint_id": "INTEGER",
            "tool_run_id": "INTEGER",
            "finding_id": "INTEGER",
        },
    )
    connection.execute(
        "CREATE INDEX IF NOT EXISTS idx_findings_run_dedup ON findings(run_id, dedup_key)"
    )
    connection.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_findings_run_evidence_hash
        ON findings(run_id, evidence_hash)
        """
    )
    connection.execute(
        """
        CREATE TABLE IF NOT EXISTS workflow_steps (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            run_id TEXT NOT NULL,
            node_name TEXT NOT NULL,
            status TEXT NOT NULL,
            started_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            finished_at TEXT,
            input_json TEXT NOT NULL DEFAULT '{}',
            output_json TEXT,
            error_json TEXT,
            FOREIGN KEY (run_id) REFERENCES runs(id) ON DELETE CASCADE
        )
        """
    )
    connection.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_workflow_steps_run_node
        ON workflow_steps(run_id, node_name)
        """
    )
    connection.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_workflow_steps_run_status
        ON workflow_steps(run_id, status)
        """
    )
    connection.execute(
        """
        CREATE TABLE IF NOT EXISTS finding_feedback (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            run_id TEXT NOT NULL,
            finding_id INTEGER NOT NULL,
            dedup_key TEXT,
            evidence_hash TEXT,
            verdict TEXT NOT NULL,
            note TEXT,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (run_id) REFERENCES runs(id) ON DELETE CASCADE,
            FOREIGN KEY (finding_id) REFERENCES findings(id) ON DELETE CASCADE
        )
        """
    )
    connection.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_finding_feedback_run
        ON finding_feedback(run_id, finding_id)
        """
    )
    connection.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_finding_feedback_dedup
        ON finding_feedback(dedup_key)
        """
    )


def add_columns(
    connection: sqlite3.Connection,
    table_name: str,
    columns: dict[str, str],
) -> None:
    existing_columns = {
        str(row["name"])
        for row in connection.execute(f"PRAGMA table_info({table_name})").fetchall()
    }
    for column_name, column_type in columns.items():
        if column_name not in existing_columns:
            connection.execute(f"ALTER TABLE {table_name} ADD COLUMN {column_name} {column_type}")


def find_existing_finding(
    connection: sqlite3.Connection,
    run_id: str,
    dedup_key: str | None,
    evidence_hash: str | None,
) -> sqlite3.Row | None:
    if not dedup_key and not evidence_hash:
        return None
    conditions = []
    params: list[Any] = [run_id]
    if dedup_key:
        conditions.append("dedup_key = ?")
        params.append(dedup_key)
    if evidence_hash:
        conditions.append("evidence_hash = ?")
        params.append(evidence_hash)
    query = f"""
        SELECT id, title, severity, confidence, status, evidence_json
        FROM findings
        WHERE run_id = ? AND ({' OR '.join(conditions)})
        ORDER BY id
        LIMIT 1
    """
    return connection.execute(query, tuple(params)).fetchone()


def load_json(value: Any) -> dict[str, Any]:
    if not isinstance(value, str):
        return {}
    try:
        loaded = json.loads(value)
    except json.JSONDecodeError:
        return {}
    return loaded if isinstance(loaded, dict) else {}


def merge_json_dicts(left: dict[str, Any], right: dict[str, Any]) -> dict[str, Any]:
    merged = dict(left)
    for key, value in right.items():
        if key not in merged:
            merged[key] = value
            continue
        existing = merged[key]
        if isinstance(existing, dict) and isinstance(value, dict):
            merged[key] = merge_json_dicts(existing, value)
        elif isinstance(existing, list) and isinstance(value, list):
            merged[key] = merge_json_lists(existing, value)
        elif existing != value:
            merged[key] = value
    return merged


def merge_json_lists(left: list[Any], right: list[Any]) -> list[Any]:
    merged = list(left)
    for item in right:
        if item not in merged:
            merged.append(item)
    return merged


def record_to_metadata(record: "RunRecord") -> dict[str, Any]:
    return {
        "run_id": record.run_id,
        "target": record.target,
        "status": record.status,
        "created_at": record.created_at,
        "run_dir": str(record.run_dir),
        "config_source": record.config_source,
        "scope": record.scope,
        "risk_policy": record.risk_policy,
        "rate_limit": record.rate_limit,
    }
