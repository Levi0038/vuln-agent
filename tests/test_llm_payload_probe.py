from pathlib import Path

from helpers import start_server
from vuln_agent.config import load_config
from vuln_agent.memory import MemoryStore
from vuln_agent.runs import create_run
from vuln_agent.safety import RiskPolicy, build_scope
from vuln_agent.tools import ToolCallContext, ToolExecutor, ToolStatus, default_registry


def make_executor(tmp_path: Path, target_url: str):
    config = load_config(project_root=tmp_path)
    scope = build_scope(target_url, config.safety)
    record = create_run(target_url, config, scope=scope.to_dict())
    store = MemoryStore(record.db_path)
    context = ToolCallContext(run_id=record.run_id, run_dir=record.run_dir, scope=scope, approved=True)
    executor = ToolExecutor(
        default_registry(),
        store,
        RiskPolicy(allow_passive=True, allow_active=True, allow_intrusive=False),
    )
    return record, store, context, executor


def test_llm_payload_probe_records_reflection_evidence(tmp_path: Path) -> None:
    server, target_url = start_server()
    try:
        target = f"{target_url}/reflect?locale=zh"
        record, store, context, executor = make_executor(tmp_path, target)

        execution = executor.execute(
            "llm_payload_probe",
            {
                "probes": [
                    {
                        "url": target,
                        "method": "GET",
                        "parameter": "locale",
                        "payload": "vulnAgentProbe123",
                        "vulnerability_type": "xss",
                        "expected_observation": "payload reflected in response body",
                    }
                ]
            },
            context,
        )
    finally:
        server.shutdown()

    assert execution.result.status == ToolStatus.OK
    assert execution.result.output["observations"]
    evidence = execution.result.output["observations"][0]["value"]
    assert evidence["payload_reflected_raw"] is True
    assert evidence["parameter"] == "locale"
    assert evidence["response_excerpt"]
    row = store.fetch_one(
        "SELECT COUNT(*) AS count FROM observations WHERE run_id = ? AND type = 'llm_payload_probe_result'",
        (record.run_id,),
    )
    assert row == {"count": 1}


def test_llm_payload_probe_blocks_high_risk_payload(tmp_path: Path) -> None:
    server, target_url = start_server()
    try:
        target = f"{target_url}/echo?q=1"
        _, _, context, executor = make_executor(tmp_path, target)

        execution = executor.execute(
            "llm_payload_probe",
            {
                "probes": [
                    {
                        "url": target,
                        "method": "GET",
                        "parameter": "q",
                        "payload": "' UNION SELECT password FROM users--",
                        "vulnerability_type": "sqli",
                    }
                ]
            },
            context,
        )
    finally:
        server.shutdown()

    assert execution.result.status == ToolStatus.ERROR
    assert execution.result.output["errors"]
    assert "blocked" in execution.result.output["errors"][0]["error"]
