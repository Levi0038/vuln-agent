from __future__ import annotations

import json
import re
from collections import defaultdict
from typing import Any
from urllib.parse import urlparse

from vuln_agent.analysis.attack_surface import classify_endpoint, classify_parameter
from vuln_agent.memory import MemoryStore


TECH_ALIASES: dict[str, tuple[str, ...]] = {
    "wordpress": ("wordpress", "wp-content", "wp-includes", "wp-json", "wp-login"),
    "drupal": ("drupal",),
    "joomla": ("joomla",),
    "php": ("php", "x-powered-by: php", ".php"),
    "phpmyadmin": ("phpmyadmin", "pma"),
    "spring": ("spring", "springboot", "spring boot", "actuator"),
    "swagger": ("swagger", "openapi", "api-docs"),
    "nginx": ("nginx", "openresty"),
    "apache": ("apache", "httpd"),
    "iis": ("iis", "asp.net", "x-aspnet"),
    "tomcat": ("tomcat", "coyote"),
    "jenkins": ("jenkins",),
    "gitlab": ("gitlab",),
    "grafana": ("grafana",),
    "kibana": ("kibana",),
    "nacos": ("nacos",),
    "nodejs": ("node.js", "nodejs", "express"),
    "cloudflare": ("cloudflare",),
}


def build_fingerprint(store: MemoryStore, run_id: str) -> dict[str, Any]:
    assets = fetch_all(
        store,
        """
        SELECT host, ip, port, scheme, service, title, tech_json, scope_status, source
        FROM assets
        WHERE run_id = ?
        ORDER BY id
        """,
        (run_id,),
    )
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
    observations = fetch_all(
        store,
        """
        SELECT source_tool, type, value_json, confidence
        FROM observations
        WHERE run_id = ?
        ORDER BY id
        """,
        (run_id,),
    )

    evidence: dict[str, list[str]] = defaultdict(list)
    headers: dict[str, str] = {}
    versions: dict[str, str] = {}
    interesting_paths: list[str] = []
    endpoint_labels: dict[str, int] = defaultdict(int)
    source_texts: list[str] = []

    for asset in assets:
        tech = load_json_object(asset.get("tech_json"))
        add_source_text(source_texts, asset.get("host"))
        add_source_text(source_texts, asset.get("service"))
        add_source_text(source_texts, asset.get("title"))
        collect_tech_fields(tech, source_texts, versions)

    for endpoint in endpoints:
        url = str(endpoint["url"])
        parsed = urlparse(url)
        path = parsed.path or "/"
        for label in classify_endpoint(url):
            endpoint_labels[label] += 1
        if is_interesting_path(path):
            interesting_paths.append(url)
        add_source_text(source_texts, path)
        add_source_text(source_texts, parsed.query)

    for parameter in parameters:
        for label in classify_parameter(parameter):
            endpoint_labels[f"parameter:{label}"] += 1
        add_source_text(source_texts, parameter.get("name"))
        add_source_text(source_texts, parameter.get("inferred_type"))

    for observation in observations:
        value = load_json_object(observation.get("value_json"))
        collect_observation(value, headers, source_texts, versions)

    technologies = infer_technologies(source_texts, headers, evidence)
    categories = infer_categories(technologies, endpoint_labels)
    return {
        "technologies": sorted(technologies),
        "versions": versions,
        "headers": headers,
        "interesting_paths": sorted(set(interesting_paths)),
        "endpoint_labels": dict(sorted(endpoint_labels.items())),
        "categories": sorted(categories),
        "evidence": {key: sorted(set(values)) for key, values in sorted(evidence.items())},
        "asset_count": len(assets),
        "endpoint_count": len(endpoints),
    }


def fetch_all(store: MemoryStore, query: str, params: tuple[Any, ...]) -> list[dict[str, Any]]:
    with store.connect() as connection:
        return [dict(row) for row in connection.execute(query, params).fetchall()]


def load_json_object(value: Any) -> dict[str, Any]:
    if isinstance(value, dict):
        return value
    if not isinstance(value, str) or not value:
        return {}
    try:
        parsed = json.loads(value)
    except json.JSONDecodeError:
        return {}
    return parsed if isinstance(parsed, dict) else {}


def add_source_text(source_texts: list[str], value: Any) -> None:
    if value is not None:
        text = str(value).strip()
        if text:
            source_texts.append(text)


def collect_tech_fields(
    tech: dict[str, Any],
    source_texts: list[str],
    versions: dict[str, str],
) -> None:
    for key, value in tech.items():
        if isinstance(value, list):
            for item in value:
                add_source_text(source_texts, item)
        elif isinstance(value, dict):
            collect_tech_fields(value, source_texts, versions)
        else:
            add_source_text(source_texts, value)
    product = str(tech.get("product") or "").strip().lower()
    version = str(tech.get("version") or "").strip()
    if product and version:
        versions[normalize_technology_name(product)] = version


def collect_observation(
    value: dict[str, Any],
    headers: dict[str, str],
    source_texts: list[str],
    versions: dict[str, str],
) -> None:
    for key in ("title", "server", "content_type", "webserver", "body_sample"):
        add_source_text(source_texts, value.get(key))
    raw_headers = value.get("headers")
    if isinstance(raw_headers, dict):
        for key, raw_value in raw_headers.items():
            header_name = str(key).lower()
            header_value = str(raw_value)
            headers[header_name] = header_value
            add_source_text(source_texts, f"{header_name}: {header_value}")
    for key in ("tech", "technologies"):
        raw_tech = value.get(key)
        if isinstance(raw_tech, list):
            for item in raw_tech:
                add_source_text(source_texts, item)
        elif isinstance(raw_tech, str):
            add_source_text(source_texts, raw_tech)
    collect_tech_fields(value, source_texts, versions)


def infer_technologies(
    source_texts: list[str],
    headers: dict[str, str],
    evidence: dict[str, list[str]],
) -> set[str]:
    haystack = "\n".join(source_texts).lower()
    detected: set[str] = set()
    for technology, aliases in TECH_ALIASES.items():
        for alias in aliases:
            if alias.lower() in haystack:
                detected.add(technology)
                evidence[technology].append(alias)
    server = headers.get("server", "").lower()
    if server:
        for token in re.split(r"[/\s,;]+", server):
            normalized = normalize_technology_name(token)
            if normalized in TECH_ALIASES:
                detected.add(normalized)
                evidence[normalized].append(f"server:{server}")
    return detected


def infer_categories(technologies: set[str], endpoint_labels: dict[str, int]) -> set[str]:
    categories: set[str] = set()
    if technologies & {"wordpress", "drupal", "joomla"}:
        categories.add("cms")
    if technologies & {"php", "phpmyadmin"}:
        categories.add("php")
    if technologies & {"spring", "tomcat"}:
        categories.add("java")
    if technologies & {"nodejs"}:
        categories.add("nodejs")
    if technologies & {"nginx", "apache", "iis", "cloudflare"}:
        categories.add("web_server")
    for label in endpoint_labels:
        if label in {"api", "admin", "upload", "auth", "debug", "config", "js"}:
            categories.add(label)
    return categories


def is_interesting_path(path: str) -> bool:
    lowered = path.lower()
    tokens = (
        ".git",
        ".env",
        "swagger",
        "openapi",
        "api-docs",
        "actuator",
        "phpinfo",
        "wp-login",
        "wp-admin",
        "admin",
        "upload",
        "backup",
        "config",
        ".js",
    )
    return any(token in lowered for token in tokens)


def normalize_technology_name(value: str) -> str:
    lowered = value.strip().lower()
    lowered = lowered.replace("openresty", "nginx")
    lowered = lowered.replace("spring boot", "spring")
    lowered = lowered.replace("node.js", "nodejs")
    return re.sub(r"[^a-z0-9_.-]+", "", lowered)
