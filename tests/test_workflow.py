from pathlib import Path

from typer.testing import CliRunner

from helpers import start_server
from vuln_agent.cli import app, scope_from_metadata
from vuln_agent.config import load_config
from vuln_agent.graph import WorkflowNode, WorkflowOptions, run_workflow
from vuln_agent.memory import MemoryStore
from vuln_agent.runs import create_run, load_run
from vuln_agent.safety import build_scope


def create_test_run(tmp_path: Path, target_url: str):
    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        f"app:\n  runs_dir: {tmp_path / 'runs'}\n",
        encoding="utf-8",
    )
    config = load_config(config_path, project_root=tmp_path)
    scope = build_scope(target_url, config.safety)
    record = create_run(target_url, config, scope=scope.to_dict())
    metadata = load_run(record.run_id, config)
    store = MemoryStore(record.db_path)
    return config_path, config, record, metadata, store


def test_workflow_runs_complete_low_risk_flow_and_persists_steps(tmp_path: Path) -> None:
    server, target_url = start_server()
    try:
        _, config, record, metadata, store = create_test_run(tmp_path, target_url)

        state = run_workflow(
            run_id=record.run_id,
            target=target_url,
            run_dir=record.run_dir,
            store=store,
            config=config,
            scope=scope_from_metadata(metadata),
            options=WorkflowOptions(approved_active=True),
        )

        steps = store.list_workflow_steps(record.run_id)
        run = store.get_run(record.run_id)
        finding_count = store.fetch_one(
            "SELECT COUNT(*) AS count FROM findings WHERE run_id = ?",
            (record.run_id,),
        )
    finally:
        server.shutdown()

    assert state.error is None
    assert run["status"] == "done"
    assert [step["node_name"] for step in steps] == [node.value for node in expected_nodes()]
    assert all(step["status"] == "completed" for step in steps)
    assert finding_count["count"] >= 5


def test_workflow_emits_tool_progress_events(tmp_path: Path) -> None:
    server, target_url = start_server()
    events = []
    try:
        _, config, record, metadata, store = create_test_run(tmp_path, target_url)

        run_workflow(
            run_id=record.run_id,
            target=target_url,
            run_dir=record.run_dir,
            store=store,
            config=config,
            scope=scope_from_metadata(metadata),
            options=WorkflowOptions(approved_active=False),
            progress_callback=events.append,
        )
    finally:
        server.shutdown()

    event_types = [event["type"] for event in events]
    assert "workflow_tool_started" in event_types
    assert "workflow_tool_finished" in event_types
    assert any(event.get("tool") == "site_crawl" for event in events)


def test_workflow_prefers_browser_crawl_for_spa_hash_routes(tmp_path: Path) -> None:
    server, target_url = start_server()
    events = []
    try:
        _, config, record, metadata, store = create_test_run(tmp_path, target_url)

        run_workflow(
            run_id=record.run_id,
            target=target_url,
            run_dir=record.run_dir,
            store=store,
            config=config,
            scope=scope_from_metadata(metadata),
            options=WorkflowOptions(
                approved_active=False,
                prefer_browser_crawl=True,
                spa_url=f"{target_url}/#/studentLogin/test",
            ),
            progress_callback=events.append,
        )

        playwright = store.fetch_one(
            """
            SELECT tool_name
            FROM tool_runs
            WHERE run_id = ? AND tool_name = 'playwright_crawl'
            """,
            (record.run_id,),
        )
    finally:
        server.shutdown()

    assert playwright == {"tool_name": "playwright_crawl"}
    assert any(event.get("tool") == "playwright_crawl" for event in events)


def test_workflow_resume_skips_completed_nodes(tmp_path: Path) -> None:
    server, target_url = start_server()
    try:
        _, config, record, metadata, store = create_test_run(tmp_path, target_url)
        init_step = store.start_workflow_step(record.run_id, WorkflowNode.INIT.value, {})
        store.finish_workflow_step(init_step, "completed", {"status": "precompleted"})

        run_workflow(
            run_id=record.run_id,
            target=target_url,
            run_dir=record.run_dir,
            store=store,
            config=config,
            scope=scope_from_metadata(metadata),
            options=WorkflowOptions(approved_active=False),
            resume=True,
        )

        init_count = store.fetch_one(
            """
            SELECT COUNT(*) AS count
            FROM workflow_steps
            WHERE run_id = ? AND node_name = ?
            """,
            (record.run_id, WorkflowNode.INIT.value),
        )
    finally:
        server.shutdown()

    assert init_count == {"count": 1}


def test_workflow_error_enters_recovery_instead_of_crashing(tmp_path: Path) -> None:
    server, target_url = start_server()
    try:
        _, config, record, metadata, store = create_test_run(tmp_path, target_url)

        state = run_workflow(
            run_id=record.run_id,
            target=target_url,
            run_dir=record.run_dir,
            store=store,
            config=config,
            scope=scope_from_metadata(metadata),
            options=WorkflowOptions(fail_at=WorkflowNode.CRAWL),
        )

        recovery = store.fetch_one(
            """
            SELECT status
            FROM workflow_steps
            WHERE run_id = ? AND node_name = ?
            """,
            (record.run_id, WorkflowNode.ERROR_RECOVERY.value),
        )
        run = store.get_run(record.run_id)
    finally:
        server.shutdown()

    assert state.error is not None
    assert recovery == {"status": "completed"}
    assert run["status"] == "error_recovery"


def test_agent_run_cli_executes_workflow(tmp_path: Path) -> None:
    server, target_url = start_server()
    try:
        config_path, _, record, _, store = create_test_run(tmp_path, target_url)

        result = CliRunner().invoke(
            app,
            [
                "agent-run",
                record.run_id,
                "--approved",
                "--config",
                str(config_path),
            ],
        )

        done_step = store.fetch_one(
            """
            SELECT status
            FROM workflow_steps
            WHERE run_id = ? AND node_name = ?
            """,
            (record.run_id, WorkflowNode.DONE.value),
        )
    finally:
        server.shutdown()

    assert result.exit_code == 0
    assert "Workflow Result" in result.output
    assert done_step == {"status": "completed"}


def expected_nodes() -> list[WorkflowNode]:
    return [
        WorkflowNode.INIT,
        WorkflowNode.SCOPE_CHECK,
        WorkflowNode.PASSIVE_RECON,
        WorkflowNode.ACTIVE_RECON,
        WorkflowNode.CRAWL,
        WorkflowNode.SURFACE_MODEL,
        WorkflowNode.SCAN_PLAN,
        WorkflowNode.SAFE_SCAN,
        WorkflowNode.BUSINESS_SCAN,
        WorkflowNode.VERIFY,
        WorkflowNode.TRIAGE,
        WorkflowNode.REPORT,
        WorkflowNode.DONE,
    ]
