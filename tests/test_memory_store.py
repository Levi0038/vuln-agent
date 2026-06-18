import json
from pathlib import Path

from vuln_agent.config import load_config
from vuln_agent.memory import MemoryStore, SCHEMA_VERSION
from vuln_agent.runs import create_run
from vuln_agent.safety import RateLimit, RiskPolicy, build_scope


def test_memory_store_initializes_schema(tmp_path: Path) -> None:
    db_path = tmp_path / "run.db"
    store = MemoryStore(db_path)

    store.initialize()

    assert db_path.exists()
    schema_info = store.fetch_one("SELECT version FROM schema_info")
    assert schema_info == {"version": SCHEMA_VERSION}


def test_create_run_initializes_database_with_run_target_and_root_asset(tmp_path: Path) -> None:
    config = load_config(project_root=tmp_path)
    scope = build_scope("https://example.com", config.safety)
    risk_policy = RiskPolicy.from_config(config.safety)
    rate_limit = RateLimit.from_config(config.safety)

    record = create_run(
        "https://example.com",
        config,
        scope=scope.to_dict(),
        risk_policy=risk_policy.to_dict(),
        rate_limit=rate_limit.to_dict(),
    )
    store = MemoryStore(record.db_path)

    run = store.fetch_one("SELECT id, target, status FROM runs WHERE id = ?", (record.run_id,))
    target = store.fetch_one(
        "SELECT normalized_target, discovery_mode FROM targets WHERE run_id = ?",
        (record.run_id,),
    )
    asset = store.fetch_one(
        "SELECT host, scope_status, source FROM assets WHERE run_id = ?",
        (record.run_id,),
    )

    assert (record.run_dir / "run.db").is_file()
    assert run == {
        "id": record.run_id,
        "target": "https://example.com",
        "status": "initialized",
    }
    assert target == {
        "normalized_target": "https://example.com",
        "discovery_mode": "broad",
    }
    assert asset == {
        "host": "example.com",
        "scope_status": "in_scope",
        "source": "target_input",
    }


def test_memory_store_inserts_scan_entities(tmp_path: Path) -> None:
    config = load_config(project_root=tmp_path)
    scope = build_scope("https://example.com", config.safety)
    record = create_run("https://example.com", config, scope=scope.to_dict())
    store = MemoryStore(record.db_path)

    asset_id = store.insert_asset(
        run_id=record.run_id,
        host="api.example.com",
        source="crawler",
        scope_status="candidate",
        scheme="https",
        port=8443,
        tech={"server": "nginx"},
    )
    endpoint_id = store.insert_endpoint(
        run_id=record.run_id,
        asset_id=asset_id,
        method="post",
        url="https://api.example.com:8443/login",
        status_code=200,
        source="crawler",
    )
    parameter_id = store.insert_parameter(endpoint_id, "username", "body", "alice", "string")
    tool_run_id = store.insert_tool_run(
        run_id=record.run_id,
        tool_name="crawler",
        input_json={"target": "https://example.com"},
        status="ok",
        parsed_json={"endpoints": 1},
    )
    observation_id = store.insert_observation(
        run_id=record.run_id,
        source_tool="crawler",
        observation_type="login_form",
        value={"url": "https://api.example.com:8443/login"},
        confidence=0.8,
    )
    finding_id = store.insert_finding(
        run_id=record.run_id,
        title="Test finding",
        severity="info",
        confidence="informational",
        evidence={"detail": "test"},
        status="informational",
        url="https://api.example.com:8443/login",
        endpoint_id=endpoint_id,
        tool_run_id=tool_run_id,
    )
    artifact_id = store.insert_artifact(
        record.run_id,
        "json",
        "artifacts/crawler.json",
        "crawler output",
        endpoint_id=endpoint_id,
        tool_run_id=tool_run_id,
        finding_id=finding_id,
    )

    assert asset_id > 0
    assert endpoint_id > 0
    assert parameter_id > 0
    assert tool_run_id > 0
    assert observation_id > 0
    assert finding_id > 0
    assert artifact_id > 0

    row = store.fetch_one("SELECT tech_json FROM assets WHERE id = ?", (asset_id,))
    assert json.loads(row["tech_json"]) == {"server": "nginx"}

    finding = store.fetch_one(
        "SELECT endpoint_id, tool_run_id FROM findings WHERE id = ?",
        (finding_id,),
    )
    artifact = store.fetch_one(
        "SELECT endpoint_id, tool_run_id, finding_id FROM artifacts WHERE id = ?",
        (artifact_id,),
    )
    assert finding == {"endpoint_id": endpoint_id, "tool_run_id": tool_run_id}
    assert artifact == {
        "endpoint_id": endpoint_id,
        "tool_run_id": tool_run_id,
        "finding_id": finding_id,
    }


def test_memory_store_updates_run_status_and_tool_run_lifecycle(tmp_path: Path) -> None:
    config = load_config(project_root=tmp_path)
    scope = build_scope("https://example.com", config.safety)
    record = create_run("https://example.com", config, scope=scope.to_dict())
    store = MemoryStore(record.db_path)

    store.update_run_status(record.run_id, "running")
    tool_run_id = store.start_tool_run(
        run_id=record.run_id,
        tool_name="http_probe",
        input_json={"target": "https://example.com"},
    )
    store.finish_tool_run(
        tool_run_id,
        status="ok",
        parsed_json={"status_code": 200},
        stdout_path="artifacts/http_probe.stdout.txt",
    )

    run = store.get_run(record.run_id)
    tool_run = store.fetch_one(
        """
        SELECT status, stdout_path, parsed_json, finished_at
        FROM tool_runs
        WHERE id = ?
        """,
        (tool_run_id,),
    )

    assert run is not None
    assert run["status"] == "running"
    assert tool_run["status"] == "ok"
    assert tool_run["stdout_path"] == "artifacts/http_probe.stdout.txt"
    assert json.loads(tool_run["parsed_json"]) == {"status_code": 200}
    assert tool_run["finished_at"] is not None


def test_memory_store_can_filter_candidate_assets_after_discovery(tmp_path: Path) -> None:
    config = load_config(project_root=tmp_path)
    scope = build_scope("https://example.com", config.safety)
    record = create_run("https://example.com", config, scope=scope.to_dict())
    store = MemoryStore(record.db_path)

    asset_id = store.insert_asset(
        run_id=record.run_id,
        host="staging.example.net",
        source="subdomain_enum",
        scope_status="candidate",
    )

    store.update_asset_scope_status(asset_id, "in_scope")
    row = store.fetch_one("SELECT scope_status FROM assets WHERE id = ?", (asset_id,))
    assert row == {"scope_status": "in_scope"}

    store.update_asset_scope_status(asset_id, "out_of_scope")
    row = store.fetch_one("SELECT scope_status FROM assets WHERE id = ?", (asset_id,))
    assert row == {"scope_status": "out_of_scope"}
