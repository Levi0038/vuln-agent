import base64
from pathlib import Path

from typer.testing import CliRunner

from vuln_agent.analysis.traffic_import import parse_burp_xml, parse_har
from vuln_agent.cli import app
from vuln_agent.config import load_config
from vuln_agent.memory import MemoryStore
from vuln_agent.runs import create_run
from vuln_agent.safety import build_scope


def test_parse_burp_xml_imports_base64_raw_request() -> None:
    raw = (
        "POST /api/profile?user_id=1 HTTP/1.1\r\n"
        "Host: example.com\r\n"
        "Content-Type: application/x-www-form-urlencoded\r\n"
        "\r\n"
        "csrf_token=stale&display_name=alice"
    )
    encoded = base64.b64encode(raw.encode("utf-8")).decode("ascii")
    requests = parse_burp_xml(f"<items><item><request base64=\"true\">{encoded}</request></item></items>")

    assert len(requests) == 1
    request = requests[0]
    assert request.method == "POST"
    assert request.url == "https://example.com/api/profile?user_id=1"
    assert request.headers["Content-Type"] == "application/x-www-form-urlencoded"
    assert {item["name"]: item["location"] for item in request.parameters()} == {
        "user_id": "query",
        "csrf_token": "body",
        "display_name": "body",
    }


def test_parse_har_imports_headers_and_body() -> None:
    har = """
    {
      "log": {
        "entries": [
          {
            "request": {
              "method": "POST",
              "url": "https://example.com/api/profile",
              "headers": [{"name": "X-CSRF-Token", "value": "old"}],
              "postData": {"text": "user_id=1&role=user"}
            }
          }
        ]
      }
    }
    """

    requests = parse_har(har)

    assert requests[0].headers["X-CSRF-Token"] == "old"
    assert requests[0].body == "user_id=1&role=user"


def test_traffic_import_cli_persists_request_templates(tmp_path: Path) -> None:
    config_path = tmp_path / "config.yaml"
    config_path.write_text(f"app:\n  runs_dir: {tmp_path / 'runs'}\n", encoding="utf-8")
    config = load_config(config_path, project_root=tmp_path)
    scope = build_scope("https://example.com", config.safety)
    record = create_run("https://example.com", config, scope=scope.to_dict())
    raw_path = tmp_path / "request.http"
    raw_path.write_bytes(
        b"GET /api/users?id=1 HTTP/1.1\r\nHost: example.com\r\nCookie: a=b\r\n\r\n",
    )

    result = CliRunner().invoke(
        app,
        ["traffic-import", record.run_id, str(raw_path), "--config", str(config_path)],
    )

    store = MemoryStore(record.db_path)
    endpoint = store.fetch_one("SELECT method, url, source FROM endpoints WHERE run_id = ?", (record.run_id,))
    observation = store.fetch_one(
        "SELECT type, value_json FROM observations WHERE run_id = ? AND type = 'imported_http_request'",
        (record.run_id,),
    )
    assert result.exit_code == 0
    assert endpoint == {
        "method": "GET",
        "url": "https://example.com/api/users?id=1",
        "source": "burp_import",
    }
    assert observation["type"] == "imported_http_request"
