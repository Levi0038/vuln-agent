import json
from pathlib import Path

from typer.testing import CliRunner

from vuln_agent.cli import app
from vuln_agent.config import load_config
from vuln_agent.memory import MemoryStore
from vuln_agent.reporting import build_report_data, render_markdown_report
from vuln_agent.runs import create_run, load_run
from vuln_agent.safety import build_scope


def create_configured_run(tmp_path: Path, target: str):
    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        f"app:\n  runs_dir: {tmp_path / 'runs'}\n",
        encoding="utf-8",
    )
    config = load_config(config_path, project_root=tmp_path)
    scope = build_scope(target, config.safety)
    record = create_run(target, config, scope=scope.to_dict())
    store = MemoryStore(record.db_path)
    return config_path, config, record, store


def test_openapi_import_cli_persists_endpoints_and_parameters(tmp_path: Path) -> None:
    target = "https://example.com"
    config_path, _, record, store = create_configured_run(tmp_path, target)
    spec_path = tmp_path / "openapi.yaml"
    spec_path.write_text(
        """
openapi: 3.0.0
servers:
  - url: https://example.com
paths:
  /api/users/{id}:
    get:
      parameters:
        - name: id
          in: path
          schema:
            type: integer
    post:
      requestBody:
        content:
          application/json:
            schema:
              type: object
              properties:
                role:
                  type: string
""",
        encoding="utf-8",
    )

    result = CliRunner().invoke(
        app,
        ["openapi-import", record.run_id, str(spec_path), "--config", str(config_path)],
    )

    endpoints = fetch_all(
        store,
        "SELECT method, url, source FROM endpoints WHERE run_id = ? ORDER BY method",
        (record.run_id,),
    )
    parameters = fetch_all(
        store,
        """
        SELECT p.name, p.location, p.inferred_type
        FROM parameters p
        JOIN endpoints e ON e.id = p.endpoint_id
        WHERE e.run_id = ?
        ORDER BY p.name
        """,
        (record.run_id,),
    )
    assert result.exit_code == 0
    assert "OpenAPI Import" in result.output
    assert {row["method"] for row in endpoints} == {"GET", "POST"}
    assert all(row["source"] == "openapi_import" for row in endpoints)
    assert {row["name"] for row in parameters} == {"id", "role"}


def test_compare_cli_records_history_delta(tmp_path: Path) -> None:
    target = "https://example.com"
    config_path, _, baseline, baseline_store = create_configured_run(tmp_path, target)
    _, _, current, current_store = create_configured_run(tmp_path, target)
    baseline_store.insert_finding(
        baseline.run_id,
        title="Old finding",
        severity="low",
        confidence="probable",
        evidence={"old": True},
        status="probable",
        url=f"{target}/old",
        dedup_key="old",
        evidence_hash="old-hash",
    )
    baseline_store.insert_finding(
        baseline.run_id,
        title="Shared finding",
        severity="medium",
        confidence="confirmed",
        evidence={"shared": True},
        status="confirmed",
        url=f"{target}/shared",
        dedup_key="shared",
        evidence_hash="shared-hash",
    )
    current_store.insert_finding(
        current.run_id,
        title="Shared finding",
        severity="medium",
        confidence="confirmed",
        evidence={"shared": True},
        status="confirmed",
        url=f"{target}/shared",
        dedup_key="shared",
        evidence_hash="shared-hash",
    )
    current_store.insert_finding(
        current.run_id,
        title="New finding",
        severity="high",
        confidence="probable",
        evidence={"new": True},
        status="probable",
        url=f"{target}/new",
        dedup_key="new",
        evidence_hash="new-hash",
    )

    result = CliRunner().invoke(
        app,
        [
            "compare",
            current.run_id,
            "--baseline-run-id",
            baseline.run_id,
            "--config",
            str(config_path),
        ],
    )
    observation = current_store.fetch_one(
        "SELECT value_json FROM observations WHERE run_id = ? AND type = 'history_compare'",
        (current.run_id,),
    )
    value = json.loads(observation["value_json"])

    assert result.exit_code == 0
    assert "History Compare" in result.output
    assert value["summary"] == {
        "baseline_total": 2,
        "current_total": 2,
        "new": 1,
        "persistent": 1,
        "resolved": 1,
    }


def test_finding_feedback_marks_false_positive_and_report_includes_feedback(tmp_path: Path) -> None:
    target = "https://example.com"
    config_path, config, record, store = create_configured_run(tmp_path, target)
    finding_id = store.insert_finding(
        record.run_id,
        title="Potential issue",
        severity="medium",
        confidence="probable",
        evidence={"url": f"{target}/issue"},
        status="probable",
        url=f"{target}/issue",
        dedup_key="issue",
        evidence_hash="issue-hash",
    )

    result = CliRunner().invoke(
        app,
        [
            "finding-feedback",
            record.run_id,
            str(finding_id),
            "false_positive",
            "--note",
            "人工复核误报",
            "--config",
            str(config_path),
        ],
    )
    finding = store.fetch_one(
        "SELECT status, confidence FROM findings WHERE id = ?",
        (finding_id,),
    )
    metadata = load_run(record.run_id, config)
    report = build_report_data(store, record.run_id, metadata)
    markdown = render_markdown_report(report)

    assert result.exit_code == 0
    assert "Finding Feedback" in result.output
    assert finding == {"status": "false_positive", "confidence": "false_positive"}
    assert report["feedback"][0]["verdict"] == "false_positive"
    assert "## 人工反馈" in markdown
    assert "人工复核误报" in markdown


def fetch_all(store: MemoryStore, query: str, params: tuple[object, ...]) -> list[dict[str, object]]:
    with store.connect() as connection:
        return [dict(row) for row in connection.execute(query, params).fetchall()]
