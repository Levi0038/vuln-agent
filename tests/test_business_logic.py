import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from typer.testing import CliRunner

from vuln_agent.agent.planner import AgentAction
from vuln_agent.agent.runner import execute_tool_action
from vuln_agent.auth import load_auth_profiles
from vuln_agent.cli import app
from vuln_agent.config import load_config
from vuln_agent.memory import MemoryStore
from vuln_agent.runs import create_run
from vuln_agent.safety import RiskPolicy, build_scope
from vuln_agent.tools import ToolCallContext, ToolExecutor, ToolStatus, default_registry


class BusinessLogicHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        cookie = self.headers.get("Cookie", "")
        if self.path.startswith("/api/me"):
            if "session=imported" in cookie:
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"id":9,"email":"imported@example.com","token":"captured-token"}')
                return
            self.send_response(401)
            self.end_headers()
            return
        if self.path.startswith("/api/users?id=1"):
            if "user=a" in cookie or "user=b" in cookie:
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"id":1,"email":"alice@example.com","token":"visible-token"}')
                return
            self.send_response(401)
            self.end_headers()
            return
        if self.path.startswith("/api/public"):
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"email":"public@example.com","api_key":"public-secret-key"}')
            return
        if self.path.startswith("/api/profile?user_id=1&is_admin=true"):
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"user_id":1,"is_admin":true}')
            return
        if self.path.startswith("/api/profile?user_id=1"):
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"user_id":1,"is_admin":false}')
            return
        self.send_response(404)
        self.end_headers()

    def log_message(self, format: str, *args: object) -> None:
        return


def start_business_server() -> tuple[ThreadingHTTPServer, str]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), BusinessLogicHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{server.server_port}"


def make_config(tmp_path: Path, target_url: str) -> tuple[Path, object, object, MemoryStore]:
    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        "\n".join(
            [
                "app:",
                f"  runs_dir: {tmp_path / 'runs'}",
                "auth:",
                "  profiles:",
                "    user_a:",
                "      role: user",
                "      headers:",
                "        Cookie: user=a",
                "    user_b:",
                "      role: user",
                "      headers:",
                "        Cookie: user=b",
                "",
            ]
        ),
        encoding="utf-8",
    )
    config = load_config(config_path, project_root=tmp_path)
    scope = build_scope(target_url, config.safety)
    record = create_run(target_url, config, scope=scope.to_dict())
    store = MemoryStore(record.db_path)
    return config_path, config, record, store


def test_business_logic_tool_compares_two_profiles_and_persists_findings(tmp_path: Path) -> None:
    server, target_url = start_business_server()
    try:
        _, config, record, store = make_config(tmp_path, target_url)
        user_endpoint = store.insert_endpoint(
            record.run_id,
            f"{target_url}/api/users?id=1",
            "test",
        )
        store.insert_endpoint(record.run_id, f"{target_url}/api/public", "test")
        store.insert_endpoint(record.run_id, f"{target_url}/api/profile?user_id=1", "test")
        profiles = load_auth_profiles(config.auth, config.project_root)
        context = ToolCallContext(
            run_id=record.run_id,
            run_dir=record.run_dir,
            scope=scope_from_record(record),
            approved=True,
            auth_profiles=profiles,
        )
        executor = ToolExecutor(
            default_registry(),
            store,
            RiskPolicy(allow_passive=True, allow_active=True, allow_intrusive=False),
        )

        execution = executor.execute(
            "business_logic",
            {
                "url": target_url,
                "endpoints": [
                    {
                        "endpoint_id": user_endpoint,
                        "method": "GET",
                        "url": f"{target_url}/api/users?id=1",
                    },
                    {"method": "GET", "url": f"{target_url}/api/public"},
                    {"method": "GET", "url": f"{target_url}/api/profile?user_id=1"},
                ],
                "profile_names": ["user_a", "user_b"],
            },
            context,
        )

        findings = fetch_findings(store, record.run_id)
        titles = {row["title"] for row in findings}
    finally:
        server.shutdown()

    assert execution.result.status == ToolStatus.OK
    assert "Potential IDOR or horizontal authorization bypass" in titles
    assert "Potential unauthenticated API access" in titles
    assert "Potential mass assignment parameter accepted" in titles
    assert any(row["endpoint_id"] == user_endpoint for row in findings)


def test_business_logic_uses_single_imported_authenticated_request(tmp_path: Path) -> None:
    server, target_url = start_business_server()
    try:
        _, config, record, store = make_config(tmp_path, target_url)
        endpoint_id = store.insert_endpoint(record.run_id, f"{target_url}/api/me", "burp_import")
        context = ToolCallContext(
            run_id=record.run_id,
            run_dir=record.run_dir,
            scope=scope_from_record(record),
            approved=True,
            auth_profiles={},
        )
        executor = ToolExecutor(
            default_registry(),
            store,
            RiskPolicy(allow_passive=True, allow_active=True, allow_intrusive=False),
        )

        execution = executor.execute(
            "business_logic",
            {
                "url": target_url,
                "endpoints": [
                    {
                        "endpoint_id": endpoint_id,
                        "method": "GET",
                        "url": f"{target_url}/api/me",
                        "headers": {"Cookie": "session=imported"},
                    }
                ],
            },
            context,
        )

        findings = fetch_findings(store, record.run_id)
        observations = execution.result.output["observations"]
    finally:
        server.shutdown()

    assert execution.result.status == ToolStatus.OK
    assert any(row["title"] == "Potential sensitive information disclosure" for row in findings)
    summary = next(item for item in observations if item["type"] == "business_logic_summary")
    assert summary["value"]["replay_mode"] == "single_authenticated_request"
    difference = next(item for item in observations if item["type"] == "auth_response_difference")
    assert difference["value"]["authenticated"]["captured_authenticated"]["status_code"] == 200
    assert difference["value"]["unauthenticated"]["status_code"] == 401


def test_agent_business_logic_enriches_empty_endpoint_input_from_imported_request(tmp_path: Path) -> None:
    server, target_url = start_business_server()
    try:
        config_path = tmp_path / "config.yaml"
        config_path.write_text(f"app:\n  runs_dir: {tmp_path / 'runs'}\n", encoding="utf-8")
        config = load_config(config_path, project_root=tmp_path)
        scope = build_scope(target_url, config.safety)
        record = create_run(target_url, config, scope=scope.to_dict())
        store = MemoryStore(record.db_path)
        endpoint_id = store.insert_endpoint(record.run_id, f"{target_url}/api/me", "burp_import")
        store.insert_observation(
            run_id=record.run_id,
            source_tool="burp_import",
            observation_type="imported_http_request",
            value={
                "method": "GET",
                "url": f"{target_url}/api/me",
                "headers": {"Cookie": "session=imported"},
                "body": "",
                "source": "burp_import",
                "endpoint_id": endpoint_id,
            },
            confidence=0.95,
        )

        summary = execute_tool_action(
            AgentAction(
                "run_tool",
                {
                    "tool_name": "business_logic",
                    "tool_input": {"url": target_url, "endpoints": []},
                },
                "测试 runner 是否补全导入请求模板。",
            ),
            config,
            record.run_id,
            [],
        )
        findings = fetch_findings(store, record.run_id)
        tool_run = store.fetch_one(
            "SELECT input_json FROM tool_runs WHERE run_id = ? AND tool_name = 'business_logic' ORDER BY id DESC LIMIT 1",
            (record.run_id,),
        )
    finally:
        server.shutdown()

    input_json = json.loads(tool_run["input_json"])
    assert config_path.exists()
    assert summary["status"] == "ok"
    assert input_json["endpoints"][0]["headers"]["Cookie"] == "session=imported"
    assert any(row["title"] == "Potential sensitive information disclosure" for row in findings)


def test_business_scan_cli_requires_approval(tmp_path: Path) -> None:
    server, target_url = start_business_server()
    try:
        config_path, _, record, _ = make_config(tmp_path, target_url)

        result = CliRunner().invoke(
            app,
            ["business-scan", record.run_id, "--config", str(config_path)],
        )
    finally:
        server.shutdown()

    assert result.exit_code == 2
    assert "requires --approved" in result.output


def test_business_scan_cli_runs_with_configured_profiles(tmp_path: Path) -> None:
    server, target_url = start_business_server()
    try:
        config_path, _, record, store = make_config(tmp_path, target_url)
        store.insert_endpoint(record.run_id, f"{target_url}/api/users?id=1", "test")

        result = CliRunner().invoke(
            app,
            ["business-scan", record.run_id, "--approved", "--config", str(config_path)],
        )
        count = store.fetch_one(
            "SELECT COUNT(*) AS count FROM findings WHERE run_id = ?",
            (record.run_id,),
        )
    finally:
        server.shutdown()

    assert result.exit_code == 0
    assert "Business Logic Scan Results" in result.output
    assert count["count"] >= 1


def test_login_script_can_supply_headers_without_storing_secret_in_snapshot(tmp_path: Path) -> None:
    script_path = tmp_path / "login.py"
    script_path.write_text(
        "import json\nprint(json.dumps({'headers': {'Cookie': 'session=script'}}))\n",
        encoding="utf-8",
    )
    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        "\n".join(
            [
                "app:",
                f"  runs_dir: {tmp_path / 'runs'}",
                "auth:",
                "  profiles:",
                "    scripted:",
                f"      login_script: {script_path.name}",
                "",
            ]
        ),
        encoding="utf-8",
    )
    config = load_config(config_path, project_root=tmp_path)
    profiles = load_auth_profiles(config.auth, config.project_root)

    assert profiles["scripted"].headers["Cookie"] == "session=script"
    assert config.sanitized_data()["auth"]["profiles"]["scripted"].get("headers") != {
        "Cookie": "session=script"
    }


def scope_from_record(record: object):
    from vuln_agent.cli import scope_from_metadata

    return scope_from_metadata({"scope": record.scope})


def fetch_findings(store: MemoryStore, run_id: str) -> list[dict[str, object]]:
    with store.connect() as connection:
        return [
            dict(row)
            for row in connection.execute(
                "SELECT title, endpoint_id FROM findings WHERE run_id = ?",
                (run_id,),
            ).fetchall()
        ]
