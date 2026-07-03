import json
import subprocess
from pathlib import Path

from vuln_agent.analysis.attack_surface import build_attack_surface, persist_attack_surface
from vuln_agent.config import load_config
from vuln_agent.memory import MemoryStore
from vuln_agent.runs import create_run
from vuln_agent.safety import RiskPolicy, build_scope
from vuln_agent.tools import ToolCallContext, ToolExecutor, ToolStatus, default_registry
from vuln_agent.tools import crawl
from helpers import start_server


def make_context(tmp_path: Path, target_url: str):
    config = load_config(project_root=tmp_path)
    scope = build_scope(target_url, config.safety)
    record = create_run(target_url, config, scope=scope.to_dict())
    store = MemoryStore(record.db_path)
    context = ToolCallContext(run_id=record.run_id, run_dir=record.run_dir, scope=scope)
    executor = ToolExecutor(default_registry(), store, RiskPolicy.from_config(config.safety))
    return record, store, context, executor


def test_site_crawl_extracts_endpoints_and_parameters(tmp_path: Path) -> None:
    server, target_url = start_server()
    try:
        record, store, context, executor = make_context(tmp_path, target_url)

        execution = executor.execute("site_crawl", {"url": target_url}, context)

        endpoints = fetch_all(store, "SELECT url, method, source FROM endpoints WHERE run_id = ?", (record.run_id,))
        parameters = fetch_all(
            store,
            """
            SELECT p.name, p.location, p.inferred_type, e.url
            FROM parameters p
            JOIN endpoints e ON e.id = p.endpoint_id
            WHERE e.run_id = ?
            """,
            (record.run_id,),
        )
        assert execution.result.status == ToolStatus.OK
        assert any(row["url"].endswith("/login?next=/admin") for row in endpoints)
        assert any(row["url"].endswith("/api/users?id=1") for row in endpoints)
        assert any(row["url"].endswith("/api/admin/debug?token=test") for row in endpoints)
        assert any(row["url"].endswith("/upload") and row["method"] == "POST" for row in endpoints)
        assert {"name": "avatar", "location": "body", "inferred_type": "file", "url": f"{target_url}/upload"} in parameters
        assert any(row["name"] == "next" and row["inferred_type"] == "url" for row in parameters)
        assert any(row["name"] == "token" and row["inferred_type"] == "secret" for row in parameters)
    finally:
        server.shutdown()


def test_katana_parses_jsonl_and_persists_parameters(tmp_path: Path, monkeypatch) -> None:
    record, store, context, executor = make_context(tmp_path, "https://example.com")
    stdout = json.dumps(
        {
            "request": {"endpoint": "https://example.com/api/users?id=1", "method": "GET"},
            "response": {"status_code": 200},
        }
    )
    monkeypatch.setattr(crawl, "find_katana", lambda: "katana")
    monkeypatch.setattr(
        crawl,
        "run_command",
        lambda command, timeout: subprocess.CompletedProcess(command, 0, stdout, ""),
    )

    execution = executor.execute("katana", {"url": "https://example.com", "depth": 2}, context)

    parameter = store.fetch_one(
        """
        SELECT p.name, p.inferred_type
        FROM parameters p
        JOIN endpoints e ON e.id = p.endpoint_id
        WHERE e.run_id = ?
        """,
        (record.run_id,),
    )
    assert execution.result.status == ToolStatus.OK
    assert parameter == {"name": "id", "inferred_type": "id_object"}


def test_attack_surface_model_groups_high_value_endpoints(tmp_path: Path) -> None:
    server, target_url = start_server()
    try:
        record, store, context, executor = make_context(tmp_path, target_url)
        executor.execute("site_crawl", {"url": target_url}, context)

        observation_id = persist_attack_surface(store, record.run_id)
        surface = build_attack_surface(store, record.run_id)

        observation = store.fetch_one(
            "SELECT source_tool, type FROM observations WHERE id = ?",
            (observation_id,),
        )
        assert observation == {"source_tool": "attack_surface", "type": "attack_surface"}
        assert surface["endpoint_count"] >= 4
        assert "api" in surface["categories"]
        assert "upload" in surface["categories"]
        assert "id_object" in surface["parameter_categories"]
    finally:
        server.shutdown()


def test_swagger_probe_records_openapi_endpoint(tmp_path: Path) -> None:
    server, target_url = start_server()
    try:
        record, store, context, executor = make_context(tmp_path, target_url)

        execution = executor.execute("swagger_probe", {"url": target_url}, context)

        endpoint = store.fetch_one(
            "SELECT url, source FROM endpoints WHERE run_id = ? AND url LIKE ?",
            (record.run_id, "%openapi.json"),
        )
        observation = store.fetch_one(
            "SELECT type FROM observations WHERE run_id = ? AND source_tool = ?",
            (record.run_id, "swagger_probe"),
        )
        assert execution.result.status == ToolStatus.OK
        assert endpoint == {"url": f"{target_url}/openapi.json", "source": "swagger_probe"}
        assert observation == {"type": "swagger_openapi"}
    finally:
        server.shutdown()


def test_playwright_crawl_reports_missing_dependency(tmp_path: Path, monkeypatch) -> None:
    record, store, context, executor = make_context(tmp_path, "https://example.com")
    monkeypatch.setattr(crawl.importlib.util, "find_spec", lambda name: None)

    execution = executor.execute("playwright_crawl", {"url": "https://example.com"}, context)

    tool_run = store.fetch_one(
        "SELECT tool_name, status, error_type FROM tool_runs WHERE run_id = ? AND tool_name = ?",
        (record.run_id, "playwright_crawl"),
    )
    assert execution.result.status.value == "error"
    assert execution.result.error_type.value == "tool_missing"
    assert tool_run == {
        "tool_name": "playwright_crawl",
        "status": "error",
        "error_type": "tool_missing",
    }


def test_katana_skips_malformed_jsonl_lines() -> None:
    parsed = crawl.parse_katana_jsonl(
        '{"request":{"endpoint":"https://example.com/api?a=1","method":"GET"}}\n'
        '{"bad":"\\uZZZZ"}\n'
    )

    assert parsed["endpoints"] == [
        {"method": "GET", "url": "https://example.com/api?a=1", "status_code": None}
    ]
    assert parsed["parameters"][0]["name"] == "a"
    assert parsed["observations"][-1]["type"] == "katana_parse_warning"


def test_katana_parser_truncates_large_output() -> None:
    output = "\n".join(
        json.dumps({"request": {"endpoint": f"https://example.com/api/{index}", "method": "GET"}})
        for index in range(5)
    )

    parsed = crawl.parse_katana_jsonl(output, max_items=2)

    assert len(parsed["endpoints"]) == 2
    assert parsed["observations"][-1]["type"] == "katana_truncated"
    assert parsed["observations"][-1]["value"]["truncated_lines"] == 3


def test_extract_api_paths_from_spa_javascript_patterns() -> None:
    html = """
    fetch('/api/student/info?id=1')
    axios.post('/auth/login', {})
    const endpoint = { url: '/upload/avatar' }
    const absolute = 'https://example.com/graphql'
    """

    paths = crawl.extract_api_paths(html, "https://example.com/app.js")

    assert "https://example.com/api/student/info?id=1" in paths
    assert "https://example.com/auth/login" in paths
    assert "https://example.com/upload/avatar" in paths
    assert "https://example.com/graphql" in paths


def test_parsed_page_extracts_semantic_evidence() -> None:
    html = """
    <html>
      <head><title>用户资料中心</title></head>
      <body>
        <button>保存资料</button>
        <form method="post" action="/api/user/profile">
          <input name="mobile" placeholder="手机号">
          <input type="submit" value="提交">
        </form>
        <script>fetch('/api/user/profile?id=1')</script>
      </body>
    </html>
    """

    parsed = crawl.ParsedPage.from_html(html, "https://example.com/account")

    assert parsed.title == "用户资料中心"
    assert "保存资料" in parsed.control_texts
    assert "提交" in parsed.forms[0]["buttons"]
    assert parsed.forms[0]["parameters"][0]["label"] == "手机号"
    assert {
        "url": "https://example.com/api/user/profile?id=1",
        "call": "fetch",
    } in [{"url": item["url"], "call": item["call"]} for item in parsed.api_contexts]


def fetch_all(store: MemoryStore, query: str, params: tuple[object, ...]) -> list[dict[str, object]]:
    with store.connect() as connection:
        return [dict(row) for row in connection.execute(query, params).fetchall()]
