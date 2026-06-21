from __future__ import annotations

import base64
import json
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlparse

import yaml

from vuln_agent.tools.crawl import infer_parameter_type


@dataclass(frozen=True)
class ImportedRequest:
    method: str
    url: str
    headers: dict[str, str] = field(default_factory=dict)
    body: str = ""
    source: str = "traffic_import"

    def parameters(self) -> list[dict[str, Any]]:
        parsed = urlparse(self.url)
        params = [
            {
                "name": name,
                "location": "query",
                "sample_value": value,
                "inferred_type": infer_parameter_type(name),
            }
            for name, value in parse_qsl(parsed.query, keep_blank_values=True)
        ]
        if self.body:
            for name, value in parse_qsl(self.body, keep_blank_values=True):
                params.append(
                    {
                        "name": name,
                        "location": "body",
                        "sample_value": value,
                        "inferred_type": infer_parameter_type(name),
                    }
                )
        return params

    def template(self, endpoint_id: int | None = None) -> dict[str, Any]:
        value = {
            "method": self.method,
            "url": self.url,
            "headers": self.headers,
            "body": self.body,
            "source": self.source,
        }
        if endpoint_id is not None:
            value["endpoint_id"] = endpoint_id
        return value


def load_traffic_requests(path: Path) -> list[ImportedRequest]:
    suffix = path.suffix.lower()
    text = path.read_text(encoding="utf-8")
    if suffix == ".har":
        return parse_har(text)
    if suffix == ".xml":
        return parse_burp_xml(text)
    if suffix in {".yaml", ".yml"}:
        return parse_structured_requests(yaml.safe_load(text))
    if suffix == ".json":
        return parse_json_traffic(text)
    if suffix in {".http", ".req", ".txt"}:
        parsed = parse_raw_http_request(text)
        return [parsed] if parsed else []
    raise ValueError(f"Unsupported traffic import format: {path.suffix}")


def parse_json_traffic(text: str) -> list[ImportedRequest]:
    loaded = json.loads(text)
    if isinstance(loaded, dict) and "log" in loaded:
        return parse_har(text)
    return parse_structured_requests(loaded)


def parse_structured_requests(value: Any) -> list[ImportedRequest]:
    items = value.get("requests") if isinstance(value, dict) else value
    if not isinstance(items, list):
        raise ValueError("Traffic JSON/YAML must contain a request list.")
    requests = []
    for item in items:
        if not isinstance(item, dict):
            continue
        url = str(item.get("url") or "").strip()
        if not url:
            continue
        headers = item.get("headers") if isinstance(item.get("headers"), dict) else {}
        requests.append(
            ImportedRequest(
                method=str(item.get("method") or "GET").upper(),
                url=url,
                headers={str(key): str(value) for key, value in headers.items()},
                body=str(item.get("body") or ""),
                source="traffic_import",
            )
        )
    return requests


def parse_har(text: str) -> list[ImportedRequest]:
    loaded = json.loads(text)
    entries = loaded.get("log", {}).get("entries", []) if isinstance(loaded, dict) else []
    requests = []
    for entry in entries:
        request = entry.get("request", {}) if isinstance(entry, dict) else {}
        url = str(request.get("url") or "").strip()
        if not url:
            continue
        headers = {
            str(item.get("name")): str(item.get("value", ""))
            for item in request.get("headers", [])
            if isinstance(item, dict) and item.get("name")
        }
        body = ""
        post_data = request.get("postData")
        if isinstance(post_data, dict):
            body = str(post_data.get("text") or "")
        requests.append(
            ImportedRequest(
                method=str(request.get("method") or "GET").upper(),
                url=url,
                headers=headers,
                body=body,
                source="har_import",
            )
        )
    return requests


def parse_burp_xml(text: str) -> list[ImportedRequest]:
    root = ET.fromstring(text)
    requests = []
    for item in root.findall(".//item"):
        raw_request = item.find("request")
        if raw_request is None or raw_request.text is None:
            continue
        raw = raw_request.text
        if raw_request.attrib.get("base64", "").lower() == "true":
            raw = base64.b64decode(raw).decode("utf-8", errors="replace")
        parsed = parse_raw_http_request(raw)
        if parsed:
            requests.append(parsed)
    return requests


def parse_raw_http_request(raw: str) -> ImportedRequest | None:
    head, _, body = raw.replace("\r\n", "\n").partition("\n\n")
    lines = [line for line in head.split("\n") if line]
    if not lines:
        return None
    first = lines[0].split()
    if len(first) < 2:
        return None
    method = first[0].upper()
    target = first[1]
    headers = {}
    for line in lines[1:]:
        name, _, value = line.partition(":")
        if name and value:
            headers[name.strip()] = value.strip()
    host = headers.get("Host") or headers.get("host")
    if target.startswith(("http://", "https://")):
        url = target
    elif host:
        url = f"https://{host}{target}"
    else:
        return None
    return ImportedRequest(method=method, url=url, headers=headers, body=body, source="burp_import")


def persist_imported_requests(store: Any, run_id: str, requests: list[ImportedRequest]) -> dict[str, int]:
    endpoint_count = 0
    parameter_count = 0
    for request in requests:
        endpoint_id = store.insert_endpoint(
            run_id=run_id,
            method=request.method,
            url=request.url,
            source=request.source,
        )
        endpoint_count += 1
        for parameter in request.parameters():
            store.insert_parameter(
                endpoint_id=endpoint_id,
                name=str(parameter["name"]),
                location=str(parameter["location"]),
                sample_value=parameter.get("sample_value"),
                inferred_type=parameter.get("inferred_type"),
            )
            parameter_count += 1
        store.insert_observation(
            run_id=run_id,
            source_tool=request.source,
            observation_type="imported_http_request",
            value=request.template(endpoint_id),
            confidence=0.95,
        )
    return {"requests": len(requests), "endpoints": endpoint_count, "parameters": parameter_count}


def enrich_endpoints_with_imported_requests(
    store: Any,
    run_id: str,
    endpoints: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """把导入流量中的 headers/body 模板补回 endpoint，供后续重放工具使用。"""

    with store.connect() as connection:
        rows = connection.execute(
            """
            SELECT value_json
            FROM observations
            WHERE run_id = ? AND type = 'imported_http_request'
            ORDER BY id
            """,
            (run_id,),
        ).fetchall()
    by_endpoint_id: dict[int, dict[str, Any]] = {}
    by_method_url: dict[tuple[str, str], dict[str, Any]] = {}
    for row in rows:
        try:
            value = json.loads(str(row["value_json"]))
        except json.JSONDecodeError:
            continue
        if not isinstance(value, dict):
            continue
        method = str(value.get("method") or "GET").upper()
        url = str(value.get("url") or "")
        template = {
            "method": method,
            "url": url,
            "headers": value.get("headers") if isinstance(value.get("headers"), dict) else {},
            "body": str(value.get("body") or ""),
            "request_source": str(value.get("source") or "traffic_import"),
        }
        endpoint_id = value.get("endpoint_id")
        if isinstance(endpoint_id, int):
            by_endpoint_id[endpoint_id] = template
        if url:
            by_method_url[(method, url)] = template

    enriched = []
    for endpoint in endpoints:
        item = dict(endpoint)
        endpoint_id = item.get("endpoint_id")
        template = None
        if isinstance(endpoint_id, int):
            template = by_endpoint_id.get(endpoint_id)
        if template is None:
            template = by_method_url.get((str(item.get("method") or "GET").upper(), str(item.get("url") or "")))
        if template:
            merged = dict(template)
            merged.update(item)
            merged["headers"] = template.get("headers", {})
            merged["body"] = template.get("body", "")
            item = merged
        enriched.append(item)
    return enriched
