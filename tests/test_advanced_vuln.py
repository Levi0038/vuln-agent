import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from vuln_agent.config import load_config
from vuln_agent.memory import MemoryStore
from vuln_agent.runs import create_run
from vuln_agent.safety import RiskPolicy, build_scope
from vuln_agent.tools import ToolCallContext, ToolExecutor, ToolStatus, default_registry


class AdvancedVulnHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        params = {key: values[-1] for key, values in parse_qs(parsed.query).items()}
        if parsed.path == "/":
            self.send_response(200)
            origin = self.headers.get("Origin")
            if origin:
                self.send_header("Access-Control-Allow-Origin", origin)
                self.send_header("Access-Control-Allow-Credentials", "true")
            host_marker = self.headers.get("X-Forwarded-Host")
            self.end_headers()
            self.wfile.write((host_marker or "ok").encode("utf-8"))
            return
        if parsed.path == "/search":
            self.send_response(200)
            self.end_headers()
            q = params.get("q", "")
            if "'" in q:
                self.wfile.write(b"You have an error in your SQL syntax")
            else:
                self.wfile.write(q.encode("utf-8"))
            return
        if parsed.path == "/fetch":
            self.send_response(400)
            self.end_headers()
            self.wfile.write(params.get("url", "").encode("utf-8"))
            return
        if parsed.path == "/login":
            self.send_response(302)
            self.send_header("Location", params.get("next", "/"))
            self.end_headers()
            return
        if parsed.path == "/api/admin/export":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"export")
            return
        if parsed.path == "/upload/avatar":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"upload")
            return
        self.send_response(404)
        self.end_headers()

    def do_POST(self) -> None:
        if self.path == "/graphql":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"data":{"__schema":{"queryType":{"name":"Query"}}}}')
            return
        self.send_response(404)
        self.end_headers()

    def log_message(self, format: str, *args: object) -> None:
        return


def start_advanced_server() -> tuple[ThreadingHTTPServer, str]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), AdvancedVulnHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{server.server_port}"


def test_advanced_vuln_scan_detects_low_risk_issue_patterns(tmp_path: Path) -> None:
    server, target_url = start_advanced_server()
    try:
        config = load_config(project_root=tmp_path)
        scope = build_scope(target_url, config.safety)
        record = create_run(target_url, config, scope=scope.to_dict())
        store = MemoryStore(record.db_path)
        endpoint_urls = [
            f"{target_url}/search?q=test",
            f"{target_url}/fetch?url=https://example.com",
            f"{target_url}/login?next=/home",
            f"{target_url}/api/admin/export",
            f"{target_url}/upload/avatar",
            f"{target_url}/graphql",
        ]
        for url in endpoint_urls:
            store.insert_endpoint(record.run_id, url=url, source="test")
        context = ToolCallContext(record.run_id, record.run_dir, scope, approved=True)
        execution = ToolExecutor(
            default_registry(),
            store,
            RiskPolicy(allow_passive=True, allow_active=True, allow_intrusive=False),
        ).execute(
            "advanced_vuln_scan",
            {"url": target_url, "endpoint_urls": endpoint_urls},
            context,
        )
        titles = {
            row["title"]
            for row in fetch_all(store, "SELECT title FROM findings WHERE run_id = ?", (record.run_id,))
        }
    finally:
        server.shutdown()

    assert execution.result.status == ToolStatus.OK
    assert "Credentialed CORS trusts untrusted origin" in titles
    assert "Potential Host header injection" in titles
    assert "GraphQL introspection appears enabled" in titles
    assert "Potential reflected XSS sink" in titles
    assert "Potential SQL error disclosure" in titles
    assert "Potential SSRF sink parameter" in titles
    assert "Potential unsafe redirect chain" in titles
    assert "Potential file upload surface" in titles
    assert "Sensitive API route requires authorization review" in titles


def fetch_all(store: MemoryStore, query: str, params: tuple[object, ...]) -> list[dict[str, object]]:
    with store.connect() as connection:
        return [dict(row) for row in connection.execute(query, params).fetchall()]
