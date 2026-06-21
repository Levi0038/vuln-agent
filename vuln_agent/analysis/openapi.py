from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urljoin
from urllib.request import urlopen

import yaml

from vuln_agent.tools.crawl import infer_parameter_type


HTTP_METHODS = {"get", "post", "put", "patch", "delete", "head", "options", "trace"}


@dataclass(frozen=True)
class OpenAPIEndpoint:
    method: str
    url: str
    parameters: list[dict[str, Any]]


def load_openapi_document(source: str, timeout_seconds: int = 20) -> dict[str, Any]:
    if source.startswith(("http://", "https://")):
        with urlopen(source, timeout=timeout_seconds) as response:
            body = response.read(2 * 1024 * 1024).decode("utf-8", errors="replace")
        return parse_openapi_document(body)
    path = Path(source)
    body = path.read_text(encoding="utf-8")
    return parse_openapi_document(body)


def parse_openapi_document(body: str) -> dict[str, Any]:
    try:
        loaded = json.loads(body)
    except json.JSONDecodeError:
        loaded = yaml.safe_load(body)
    if not isinstance(loaded, dict):
        raise ValueError("OpenAPI document must be a mapping.")
    if not isinstance(loaded.get("paths"), dict):
        raise ValueError("OpenAPI document must contain a paths mapping.")
    return loaded


def extract_openapi_endpoints(document: dict[str, Any], base_url: str | None = None) -> list[OpenAPIEndpoint]:
    resolved_base_url = base_url or infer_base_url(document)
    paths = document.get("paths", {})
    endpoints: list[OpenAPIEndpoint] = []
    if not isinstance(paths, dict):
        return endpoints
    for raw_path, path_item in paths.items():
        if not isinstance(path_item, dict):
            continue
        path_parameters = normalize_parameters(path_item.get("parameters", []))
        for method, operation in path_item.items():
            if method.lower() not in HTTP_METHODS or not isinstance(operation, dict):
                continue
            parameters = [*path_parameters, *normalize_parameters(operation.get("parameters", []))]
            request_body = operation.get("requestBody")
            parameters.extend(extract_body_parameters(request_body))
            endpoints.append(
                OpenAPIEndpoint(
                    method=method.upper(),
                    url=urljoin(resolved_base_url.rstrip("/") + "/", str(raw_path).lstrip("/")),
                    parameters=parameters,
                )
            )
    return endpoints


def infer_base_url(document: dict[str, Any]) -> str:
    servers = document.get("servers")
    if isinstance(servers, list) and servers:
        first = servers[0]
        if isinstance(first, dict) and first.get("url"):
            return str(first["url"])
    host = document.get("host")
    if isinstance(host, str) and host:
        schemes = document.get("schemes")
        scheme = "https"
        if isinstance(schemes, list) and schemes:
            scheme = str(schemes[0])
        base_path = str(document.get("basePath") or "/")
        return f"{scheme}://{host}{base_path}"
    raise ValueError("OpenAPI base URL is missing. Pass --base-url.")


def normalize_parameters(raw_parameters: Any) -> list[dict[str, Any]]:
    if not isinstance(raw_parameters, list):
        return []
    parameters = []
    for raw in raw_parameters:
        if not isinstance(raw, dict) or "$ref" in raw:
            continue
        name = raw.get("name")
        if not name:
            continue
        location = str(raw.get("in") or "query")
        schema = raw.get("schema") if isinstance(raw.get("schema"), dict) else {}
        inferred = str(schema.get("type") or infer_parameter_type(str(name)))
        parameters.append(
            {
                "name": str(name),
                "location": "body" if location == "formData" else location,
                "sample_value": sample_for_type(inferred),
                "inferred_type": infer_parameter_type(str(name), inferred),
            }
        )
    return parameters


def extract_body_parameters(request_body: Any) -> list[dict[str, Any]]:
    if not isinstance(request_body, dict):
        return []
    content = request_body.get("content")
    if not isinstance(content, dict):
        return []
    parameters = []
    for media in content.values():
        if not isinstance(media, dict):
            continue
        schema = media.get("schema")
        if not isinstance(schema, dict):
            continue
        properties = schema.get("properties")
        if not isinstance(properties, dict):
            continue
        for name, raw_property in properties.items():
            property_schema = raw_property if isinstance(raw_property, dict) else {}
            inferred = str(property_schema.get("type") or infer_parameter_type(str(name)))
            parameters.append(
                {
                    "name": str(name),
                    "location": "body",
                    "sample_value": sample_for_type(inferred),
                    "inferred_type": infer_parameter_type(str(name), inferred),
                }
            )
    return parameters


def sample_for_type(value_type: str) -> str:
    if value_type in {"integer", "number"}:
        return "1"
    if value_type == "boolean":
        return "false"
    return ""
