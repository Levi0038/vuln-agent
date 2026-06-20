import json
from pathlib import Path

from vuln_agent.config import load_config
from vuln_agent.memory import MemoryStore
from vuln_agent.runs import create_run
from vuln_agent.safety import RiskPolicy, build_scope
from vuln_agent.tools import ToolCallContext, ToolExecutor, ToolStatus, default_registry
from helpers import start_server


def make_recon_context(tmp_path: Path, target_url: str):
    config = load_config(project_root=tmp_path)
    scope = build_scope(target_url, config.safety)
    record = create_run(
        target_url,
        config,
        scope=scope.to_dict(),
        risk_policy=RiskPolicy.from_config(config.safety).to_dict(),
    )
    store = MemoryStore(record.db_path)
    context = ToolCallContext(run_id=record.run_id, run_dir=record.run_dir, scope=scope)
    executor = ToolExecutor(default_registry(), store, RiskPolicy.from_config(config.safety))
    return record, store, context, executor


def test_web_probe_fetches_status_title_headers_and_persists_entities(tmp_path: Path) -> None:
    server, target_url = start_server()
    try:
        record, store, context, executor = make_recon_context(tmp_path, target_url)

        execution = executor.execute("web_probe", {"url": target_url}, context)

        assert execution.result.status == ToolStatus.OK
        tool_run = store.fetch_one(
            "SELECT status, parsed_json FROM tool_runs WHERE id = ?",
            (execution.tool_run_id,),
        )
        endpoint = store.fetch_one(
            "SELECT url, status_code, source FROM endpoints WHERE run_id = ? AND url = ?",
            (record.run_id, target_url),
        )
        observation = store.fetch_one(
            "SELECT type, value_json FROM observations WHERE run_id = ? AND type = ?",
            (record.run_id, "web_probe"),
        )
        parsed = json.loads(tool_run["parsed_json"])
        observed = json.loads(observation["value_json"])

        assert tool_run["status"] == "ok"
        assert parsed["output"]["observations"][0]["value"]["title"] == "Stage 4 Target"
        assert endpoint == {"url": target_url, "status_code": 200, "source": "web_probe"}
        assert observed["title"] == "Stage 4 Target"
    finally:
        server.shutdown()


def test_robots_and_sitemap_probe_persist_observations_and_endpoints(tmp_path: Path) -> None:
    server, target_url = start_server()
    try:
        record, store, context, executor = make_recon_context(tmp_path, target_url)

        robots = executor.execute("robots_probe", {"url": target_url}, context)
        sitemap = executor.execute("sitemap_probe", {"url": target_url}, context)

        robots_observation = store.fetch_one(
            "SELECT value_json FROM observations WHERE run_id = ? AND type = ?",
            (record.run_id, "robots_txt"),
        )
        sitemap_observation = store.fetch_one(
            "SELECT value_json FROM observations WHERE run_id = ? AND type = ?",
            (record.run_id, "sitemap_xml"),
        )
        sitemap_endpoint = store.fetch_one(
            "SELECT url, source FROM endpoints WHERE source = ? AND url LIKE ?",
            ("sitemap_probe", "%/from-sitemap"),
        )

        assert robots.result.status == ToolStatus.OK
        assert sitemap.result.status == ToolStatus.OK
        assert "/admin" in json.loads(robots_observation["value_json"])["disallow"]
        assert sitemap_endpoint["source"] == "sitemap_probe"
        assert json.loads(sitemap_observation["value_json"])["urls"]
    finally:
        server.shutdown()


def test_dns_probe_resolves_localhost_and_persists_observation(tmp_path: Path) -> None:
    config = load_config(project_root=tmp_path)
    scope = build_scope("localhost", config.safety)
    record = create_run("localhost", config, scope=scope.to_dict())
    store = MemoryStore(record.db_path)
    context = ToolCallContext(run_id=record.run_id, run_dir=record.run_dir, scope=scope)
    executor = ToolExecutor(default_registry(), store, RiskPolicy.from_config(config.safety))

    execution = executor.execute("dns_probe", {"host": "localhost"}, context)

    observation = store.fetch_one(
        "SELECT type, value_json FROM observations WHERE run_id = ? AND type = ?",
        (record.run_id, "dns_resolution"),
    )
    assert execution.result.status == ToolStatus.OK
    assert observation["type"] == "dns_resolution"
    assert json.loads(observation["value_json"])["addresses"]


def test_dns_probe_records_cname_and_mx_when_available(tmp_path: Path, monkeypatch) -> None:
    from vuln_agent.tools import recon

    monkeypatch.setattr(recon, "resolve_cname", lambda host: "canonical.example.com")
    monkeypatch.setattr(
        recon,
        "resolve_mx",
        lambda host, timeout: [{"exchange": "mail.example.com", "preference": 10}],
    )
    config = load_config(project_root=tmp_path)
    scope = build_scope("example.com", config.safety)
    record = create_run("example.com", config, scope=scope.to_dict())
    store = MemoryStore(record.db_path)
    context = ToolCallContext(run_id=record.run_id, run_dir=record.run_dir, scope=scope)
    executor = ToolExecutor(default_registry(), store, RiskPolicy.from_config(config.safety))

    execution = executor.execute("dns_probe", {"host": "example.com"}, context)

    observation = store.fetch_one(
        "SELECT value_json FROM observations WHERE run_id = ? AND type = ?",
        (record.run_id, "dns_resolution"),
    )
    value = json.loads(observation["value_json"])
    assert execution.result.status == ToolStatus.OK
    assert value["cname"] == "canonical.example.com"
    assert value["mx"] == [{"exchange": "mail.example.com", "preference": 10}]


def test_recon_tool_scope_preflight_blocks_out_of_scope_url(tmp_path: Path) -> None:
    server, target_url = start_server()
    try:
        config_path = tmp_path / "config.yaml"
        config_path.write_text(
            "safety:\n  candidate_assets_enabled: false\n",
            encoding="utf-8",
        )
        config = load_config(config_path, project_root=tmp_path)
        scope = build_scope("https://example.com", config.safety)
        record = create_run("https://example.com", config, scope=scope.to_dict())
        store = MemoryStore(record.db_path)
        context = ToolCallContext(run_id=record.run_id, run_dir=record.run_dir, scope=scope)
        executor = ToolExecutor(default_registry(), store, RiskPolicy.from_config(config.safety))

        execution = executor.execute("web_probe", {"url": target_url}, context)

        assert execution.result.status == ToolStatus.SKIPPED
        assert execution.result.error_type.value == "out_of_scope"
    finally:
        server.shutdown()
