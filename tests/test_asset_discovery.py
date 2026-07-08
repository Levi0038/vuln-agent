import json
import subprocess
from pathlib import Path

from vuln_agent.config import load_config
from vuln_agent.memory import MemoryStore
from vuln_agent.runs import create_run
from vuln_agent.safety import RiskPolicy, build_scope
from vuln_agent.tools import ToolCallContext, ToolExecutor, ToolStatus, default_registry
from vuln_agent.tools import asset_discovery


def make_context(tmp_path: Path, target_url: str = "https://example.com"):
    config = load_config(project_root=tmp_path)
    scope = build_scope(target_url, config.safety)
    record = create_run(target_url, config, scope=scope.to_dict())
    store = MemoryStore(record.db_path)
    context = ToolCallContext(run_id=record.run_id, run_dir=record.run_dir, scope=scope)
    executor = ToolExecutor(default_registry(), store, RiskPolicy.from_config(config.safety))
    return record, store, context, executor


def test_asset_discovery_parses_crtsh_and_persists_assets(tmp_path: Path, monkeypatch) -> None:
    record, store, context, executor = make_context(tmp_path)
    crtsh_json = json.dumps(
        [
            {"name_value": "api.example.com\n*.dev.example.com"},
            {"name_value": "outside.example.net"},
        ]
    )
    monkeypatch.setattr(asset_discovery, "http_get", lambda *args, **kwargs: crtsh_json)

    execution = executor.execute(
        "asset_discovery",
        {"domain": "example.com", "sources": ["crtsh"], "max_results": 10},
        context,
    )

    rows = store.fetch_one(
        """
        SELECT COUNT(*) AS count
        FROM assets
        WHERE run_id = ? AND source = 'asset_discovery'
        """,
        (record.run_id,),
    )
    summary = store.fetch_one(
        """
        SELECT value_json
        FROM observations
        WHERE run_id = ? AND type = 'asset_discovery_summary'
        """,
        (record.run_id,),
    )
    assert execution.result.status == ToolStatus.OK
    assert rows == {"count": 2}
    assert json.loads(summary["value_json"])["asset_count"] == 2


def test_asset_discovery_uses_ksubdomain_to_verify_candidates(tmp_path: Path, monkeypatch) -> None:
    record, store, context, executor = make_context(tmp_path)
    crtsh_json = json.dumps(
        [
            {"name_value": "api.example.com\nold.example.com"},
        ]
    )
    fake_ksubdomain = tmp_path / "ksubdomain.exe"
    fake_ksubdomain.write_text("fake", encoding="utf-8")
    monkeypatch.setattr(asset_discovery, "http_get", lambda *args, **kwargs: crtsh_json)
    monkeypatch.setattr(
        asset_discovery.subprocess,
        "run",
        lambda command, **kwargs: subprocess.CompletedProcess(
            command,
            0,
            stdout="api.example.com => 192.0.2.10\n",
            stderr="",
        ),
    )

    execution = executor.execute(
        "asset_discovery",
        {
            "domain": "example.com",
            "sources": ["crtsh", "ksubdomain"],
            "ksubdomain_path": str(fake_ksubdomain),
            "max_results": 10,
        },
        context,
    )

    assets = execution.result.output["assets"]
    summary = store.fetch_one(
        """
        SELECT value_json
        FROM observations
        WHERE run_id = ? AND type = 'asset_discovery_summary'
        """,
        (record.run_id,),
    )
    parsed_summary = json.loads(summary["value_json"])

    assert execution.result.status == ToolStatus.OK
    assert next(item for item in assets if item["host"] == "api.example.com")["dns_verified"] is True
    assert next(item for item in assets if item["host"] == "api.example.com")["ip"] == "192.0.2.10"
    assert next(item for item in assets if item["host"] == "old.example.com")["dns_verified"] is False
    assert any(item["source"] == "ksubdomain" and item["count"] == 1 for item in parsed_summary["sources"])


def test_asset_discovery_skips_unconfigured_mapping_platforms(tmp_path: Path, monkeypatch) -> None:
    _, _, context, executor = make_context(tmp_path)
    monkeypatch.setattr(asset_discovery, "http_get", lambda *args, **kwargs: "[]")
    for key in ("FOFA_EMAIL", "FOFA_KEY", "SHODAN_API_KEY"):
        monkeypatch.delenv(key, raising=False)

    execution = executor.execute(
        "asset_discovery",
        {"domain": "example.com", "sources": ["fofa", "shodan"], "max_results": 10},
        context,
    )

    summary = execution.result.output["observations"][0]["value"]
    assert execution.result.status == ToolStatus.OK
    assert summary["asset_count"] == 0
    assert all(item["skipped"] for item in summary["sources"])


def test_asset_discovery_supports_ip_targets_with_reverse_dns(tmp_path: Path, monkeypatch) -> None:
    _, _, context, executor = make_context(tmp_path)
    monkeypatch.setattr(
        asset_discovery.socket,
        "gethostbyaddr",
        lambda ip: ("host.example.com", [], ["alias.example.com"]),
    )

    execution = executor.execute(
        "asset_discovery",
        {"target": "192.0.2.10", "sources": ["reverse_dns", "crtsh"]},
        context,
    )

    assert execution.result.status == ToolStatus.OK
    assert len(execution.result.output["assets"]) == 2


def test_mapping_platform_endpoints_support_fofa_and_quake() -> None:
    fofa = asset_discovery.platform_endpoint(
        "fofa",
        "example.com",
        "domain",
        {"FOFA_EMAIL": "user@example.com", "FOFA_KEY": "k"},
        10,
    )
    quake = asset_discovery.platform_endpoint(
        "quake",
        "example.com",
        "domain",
        {"QUAKE_TOKEN": "token"},
        10,
    )
    shodan_ip = asset_discovery.platform_endpoint(
        "shodan",
        "192.0.2.10",
        "ip",
        {"SHODAN_API_KEY": "key"},
        10,
    )

    assert fofa is not None
    assert "qbase64=" in fofa["url"]
    assert quake is not None
    assert quake["method"] == "POST"
    assert "example.com" in quake["body"]
    assert shodan_ip is not None
    assert "/shodan/host/192.0.2.10" in shodan_ip["url"]
