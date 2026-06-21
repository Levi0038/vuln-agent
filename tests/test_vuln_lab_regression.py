import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs

from vuln_agent.analysis.traffic_import import ImportedRequest, enrich_endpoints_with_imported_requests, persist_imported_requests
from vuln_agent.auth import load_auth_profiles
from vuln_agent.config import load_config
from vuln_agent.memory import MemoryStore
from vuln_agent.runs import create_run
from vuln_agent.safety import RiskPolicy, build_scope
from vuln_agent.tools import ToolCallContext, ToolExecutor, ToolStatus, default_registry


class VulnerableLabHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        if self.path.startswith("/api/form"):
            cookie = self.headers.get("Cookie", "")
            token = "fresh-a" if "user=a" in cookie else "fresh-b"
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write((f'{{"csrf_token":"{token}"}}').encode("utf-8"))
            return
        self.send_response(404)
        self.end_headers()

    def do_POST(self) -> None:
        if not self.path.startswith("/api/profile"):
            self.send_response(404)
            self.end_headers()
            return
        cookie = self.headers.get("Cookie", "")
        expected_token = "fresh-a" if "user=a" in cookie else "fresh-b"
        raw_body = self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode("utf-8")
        params = {key: values[-1] for key, values in parse_qs(raw_body, keep_blank_values=True).items()}
        if params.get("csrf_token") != expected_token:
            self.send_response(403)
            self.end_headers()
            self.wfile.write(b"bad csrf")
            return
        user_id = params.get("user_id", "1")
        is_admin = params.get("is_admin") == "true" or params.get("role") == "admin"
        if user_id not in {"1", "2"}:
            self.send_response(404)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(
            (
                '{"user_id":'
                + user_id
                + ',"email":"user'
                + user_id
                + '@example.com","is_admin":'
                + str(is_admin).lower()
                + "}"
            ).encode("utf-8")
        )

    def log_message(self, format: str, *args: object) -> None:
        return


def start_lab_server() -> tuple[ThreadingHTTPServer, str]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), VulnerableLabHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{server.server_port}"


def test_replay_imported_request_replaces_token_and_detects_idor_mass_assignment(tmp_path: Path) -> None:
    server, target_url = start_lab_server()
    try:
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
        persist_imported_requests(
            store,
            record.run_id,
            [
                ImportedRequest("GET", f"{target_url}/api/form", source="lab_import"),
                ImportedRequest(
                    "POST",
                    f"{target_url}/api/profile",
                    headers={"Content-Type": "application/x-www-form-urlencoded"},
                    body="user_id=1&csrf_token=stale&display_name=alice",
                    source="lab_import",
                ),
            ],
        )
        with store.connect() as connection:
            rows = connection.execute(
                "SELECT id, method, url FROM endpoints WHERE run_id = ? ORDER BY id",
                (record.run_id,),
            ).fetchall()
        endpoints = enrich_endpoints_with_imported_requests(
            store,
            record.run_id,
            [
                {"endpoint_id": int(row["id"]), "method": str(row["method"]), "url": str(row["url"])}
                for row in rows
            ],
        )
        profiles = load_auth_profiles(config.auth, config.project_root)
        context = ToolCallContext(
            run_id=record.run_id,
            run_dir=record.run_dir,
            scope=scope,
            approved=True,
            auth_profiles=profiles,
        )
        execution = ToolExecutor(
            default_registry(),
            store,
            RiskPolicy(allow_passive=True, allow_active=True, allow_intrusive=False),
        ).execute(
            "business_logic",
            {
                "url": target_url,
                "endpoints": endpoints,
                "profile_names": ["user_a", "user_b"],
                "allow_unsafe_methods": True,
                "max_mutations_per_endpoint": 5,
            },
            context,
        )
        with store.connect() as connection:
            titles = {
                row["title"]
                for row in connection.execute(
                    "SELECT title FROM findings WHERE run_id = ?",
                    (record.run_id,),
                ).fetchall()
            }
    finally:
        server.shutdown()

    assert execution.result.status == ToolStatus.OK
    assert "Potential IDOR through body parameter mutation" in titles
    assert "Potential mass assignment parameter accepted" in titles
