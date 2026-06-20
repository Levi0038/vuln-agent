from __future__ import annotations

import json
from collections import defaultdict
from typing import Any
from urllib.parse import urlparse

from vuln_agent.memory import MemoryStore


SURFACE_KEYWORDS = {
    "auth": ("login", "signin", "signup", "logout", "password", "session", "oauth", "sso"),
    "admin": ("admin", "manage", "dashboard", "console", "backend"),
    "api": ("/api/", "/v1/", "/v2/", "graphql", "openapi", "swagger"),
    "upload": ("upload", "import", "attachment", "avatar", "file"),
    "search": ("search", "query", "keyword", "filter", "q="),
    "redirect": ("redirect", "return", "callback", "next=", "url="),
    "file": ("download", "path=", "file=", "filename", "export"),
    "id_object": ("id=", "uid=", "user_id", "order_id", "account_id"),
    "debug": ("debug", "trace", "actuator", "phpinfo", "status"),
    "config": ("config", ".env", "settings", "backup", "swagger.json", "openapi.json"),
    "js": (".js",),
}


def build_attack_surface(store: MemoryStore, run_id: str) -> dict[str, Any]:
    endpoints = fetch_all(
        store,
        """
        SELECT id, method, url, status_code, source
        FROM endpoints
        WHERE run_id = ?
        ORDER BY id
        """,
        (run_id,),
    )
    parameters = fetch_all(
        store,
        """
        SELECT p.endpoint_id, p.name, p.location, p.sample_value, p.inferred_type, e.url
        FROM parameters p
        JOIN endpoints e ON e.id = p.endpoint_id
        WHERE e.run_id = ?
        ORDER BY p.id
        """,
        (run_id,),
    )

    categories: dict[str, list[dict[str, Any]]] = defaultdict(list)
    high_value: list[dict[str, Any]] = []
    for endpoint in endpoints:
        labels = classify_endpoint(str(endpoint["url"]))
        item = {
            "endpoint_id": endpoint["id"],
            "method": endpoint["method"],
            "url": endpoint["url"],
            "source": endpoint["source"],
            "labels": labels,
        }
        for label in labels:
            categories[label].append(item)
        if any(label in {"auth", "admin", "api", "upload", "debug", "config"} for label in labels):
            high_value.append(item)

    parameter_categories: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for parameter in parameters:
        labels = classify_parameter(parameter)
        item = {
            "endpoint_id": parameter["endpoint_id"],
            "url": parameter["url"],
            "name": parameter["name"],
            "location": parameter["location"],
            "inferred_type": parameter["inferred_type"],
            "labels": labels,
        }
        for label in labels:
            parameter_categories[label].append(item)

    return {
        "endpoint_count": len(endpoints),
        "parameter_count": len(parameters),
        "categories": {key: values for key, values in sorted(categories.items())},
        "parameter_categories": {key: values for key, values in sorted(parameter_categories.items())},
        "high_value_endpoints": high_value,
    }


def persist_attack_surface(store: MemoryStore, run_id: str) -> int:
    surface = build_attack_surface(store, run_id)
    return store.insert_observation(
        run_id=run_id,
        source_tool="attack_surface",
        observation_type="attack_surface",
        value=surface,
        confidence=0.85,
    )


def classify_endpoint(url: str) -> list[str]:
    lowered = url.lower()
    labels = [
        label
        for label, keywords in SURFACE_KEYWORDS.items()
        if any(keyword in lowered for keyword in keywords)
    ]
    if not labels and urlparse(url).query:
        labels.append("parameterized")
    return labels or ["general"]


def classify_parameter(parameter: dict[str, Any]) -> list[str]:
    name = str(parameter["name"]).lower()
    inferred_type = str(parameter.get("inferred_type") or "").lower()
    labels = []
    if inferred_type in {"file", "id_object", "search", "url", "secret"}:
        labels.append(inferred_type)
    if any(token in name for token in ("redirect", "next", "return", "callback", "url")):
        labels.append("redirect")
    if any(token in name for token in ("id", "uid", "user", "order", "account")):
        labels.append("id_object")
    if any(token in name for token in ("q", "query", "search", "keyword")):
        labels.append("search")
    return sorted(set(labels)) or ["input"]


def fetch_all(store: MemoryStore, query: str, params: tuple[Any, ...]) -> list[dict[str, Any]]:
    with store.connect() as connection:
        return [dict(row) for row in connection.execute(query, params).fetchall()]


def compact_surface_for_table(surface: dict[str, Any]) -> list[tuple[str, int]]:
    categories = surface.get("categories", {})
    if not isinstance(categories, dict):
        return []
    return sorted((key, len(value)) for key, value in categories.items())


def load_surface_observation(row: dict[str, Any]) -> dict[str, Any]:
    return json.loads(str(row["value_json"]))
