import json
import subprocess
from pathlib import Path

from vuln_agent.config import load_config
from vuln_agent.memory import MemoryStore
from vuln_agent.runs import create_run
from vuln_agent.safety import RiskPolicy, build_scope
from vuln_agent.tools import ToolCallContext, ToolErrorType, ToolExecutor, ToolStatus, default_registry
from vuln_agent.tools import external


def make_context(tmp_path: Path, target_url: str = "https://example.com"):
    config = load_config(project_root=tmp_path)
    scope = build_scope(target_url, config.safety)
    record = create_run(target_url, config, scope=scope.to_dict())
    store = MemoryStore(record.db_path)
    context = ToolCallContext(run_id=record.run_id, run_dir=record.run_dir, scope=scope)
    executor = ToolExecutor(default_registry(), store, RiskPolicy.from_config(config.safety))
    return record, store, context, executor


def test_pd_httpx_parses_jsonl_and_persists_entities(tmp_path: Path, monkeypatch) -> None:
    record, store, context, executor = make_context(tmp_path)
    stdout = json.dumps(
        {
            "url": "https://example.com",
            "status_code": 200,
            "title": "Example",
            "webserver": "nginx",
            "tech": ["nginx"],
        }
    )
    monkeypatch.setattr(external, "find_executable", lambda name: "httpx")
    monkeypatch.setattr(
        external,
        "run_command",
        lambda command, timeout: subprocess.CompletedProcess(command, 0, stdout, ""),
    )

    execution = executor.execute("pd_httpx", {"url": "https://example.com"}, context)

    endpoint = store.fetch_one(
        "SELECT url, status_code, source FROM endpoints WHERE run_id = ? AND source = ?",
        (record.run_id, "pd_httpx"),
    )
    observation = store.fetch_one(
        "SELECT type, value_json FROM observations WHERE run_id = ? AND type = ?",
        (record.run_id, "pd_httpx"),
    )
    assert execution.result.status == ToolStatus.OK
    assert endpoint == {"url": "https://example.com", "status_code": 200, "source": "pd_httpx"}
    assert json.loads(observation["value_json"])["title"] == "Example"


def test_nmap_parses_xml_and_persists_open_ports(tmp_path: Path, monkeypatch) -> None:
    record, store, context, executor = make_context(tmp_path)
    xml = """<?xml version="1.0"?>
    <nmaprun>
      <host>
        <address addr="93.184.216.34" addrtype="ipv4"/>
        <ports>
          <port protocol="tcp" portid="443">
            <state state="open"/>
            <service name="https" product="nginx" version="1.24"/>
          </port>
        </ports>
      </host>
    </nmaprun>
    """
    monkeypatch.setattr(external, "find_executable", lambda name: "nmap")
    monkeypatch.setattr(
        external,
        "run_command",
        lambda command, timeout: subprocess.CompletedProcess(command, 0, xml, ""),
    )

    execution = executor.execute("nmap", {"target": "example.com", "ports": "443"}, context)

    asset = store.fetch_one(
        "SELECT host, ip, port, service, source FROM assets WHERE run_id = ? AND source = ?",
        (record.run_id, "nmap"),
    )
    observation = store.fetch_one(
        "SELECT type, value_json FROM observations WHERE run_id = ? AND type = ?",
        (record.run_id, "nmap_port"),
    )
    assert execution.result.status == ToolStatus.OK
    assert asset == {
        "host": "example.com",
        "ip": "93.184.216.34",
        "port": 443,
        "service": "https",
        "source": "nmap",
    }
    assert json.loads(observation["value_json"])["product"] == "nginx"


def test_nmap_normalizes_llm_top_ports_alias(tmp_path: Path, monkeypatch) -> None:
    _, _, context, executor = make_context(tmp_path)
    captured = {}
    monkeypatch.setattr(external, "find_executable", lambda name: "nmap")

    def fake_run_command(command, timeout):
        captured["command"] = command
        return subprocess.CompletedProcess(command, 0, "<nmaprun></nmaprun>", "")

    monkeypatch.setattr(external, "run_command", fake_run_command)

    execution = executor.execute("nmap", {"url": "https://example.com", "ports": "top-1000"}, context)

    assert execution.result.status == ToolStatus.OK
    assert "--top-ports" in captured["command"]
    assert "1000" in captured["command"]
    assert "-p" not in captured["command"]


def test_external_tools_report_missing_binary(tmp_path: Path, monkeypatch) -> None:
    _, _, context, executor = make_context(tmp_path)
    monkeypatch.setattr(external, "find_pd_httpx", lambda: None)

    execution = executor.execute("pd_httpx", {"url": "https://example.com"}, context)

    assert execution.result.status == ToolStatus.ERROR
    assert execution.result.error_type == ToolErrorType.TOOL_MISSING
