from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml


@dataclass(frozen=True)
class HttpRule:
    id: str
    name: str
    severity: str
    path: str
    method: str = "GET"
    confidence: str = "probable"
    match: dict[str, Any] | None = None
    evidence_hint: str | None = None


@dataclass(frozen=True)
class HttpResponseView:
    url: str
    status_code: int
    headers: dict[str, str]
    body: str


@dataclass(frozen=True)
class RuleMatch:
    rule: HttpRule
    url: str
    evidence: dict[str, Any]


def load_rules(rules_dir: Path) -> list[HttpRule]:
    rules = []
    for path in sorted(rules_dir.rglob("*.yaml")):
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            continue
        rules.append(
            HttpRule(
                id=str(data["id"]),
                name=str(data["name"]),
                severity=str(data.get("severity", "info")),
                confidence=str(data.get("confidence", "probable")),
                path=str(data.get("path", "/")),
                method=str(data.get("method", "GET")).upper(),
                match=dict(data.get("match", {})),
                evidence_hint=data.get("evidence_hint"),
            )
        )
    return rules


def match_rule(rule: HttpRule, response: HttpResponseView) -> RuleMatch | None:
    conditions = rule.match or {}
    evidence: dict[str, Any] = {
        "rule_id": rule.id,
        "url": response.url,
        "status_code": response.status_code,
    }

    expected_status = conditions.get("status")
    if expected_status is not None and response.status_code != int(expected_status):
        return None

    body_contains = [str(item) for item in conditions.get("body_contains", [])]
    matched_body_tokens = [token for token in body_contains if token in response.body]
    if body_contains and not matched_body_tokens:
        return None
    if matched_body_tokens:
        evidence["body_contains"] = matched_body_tokens

    body_regex = [str(item) for item in conditions.get("body_regex", [])]
    matched_regex = [pattern for pattern in body_regex if re.search(pattern, response.body, re.I)]
    if body_regex and not matched_regex:
        return None
    if matched_regex:
        evidence["body_regex"] = matched_regex

    header_contains = dict(conditions.get("header_contains", {}))
    matched_headers = {}
    normalized_headers = {key.lower(): value for key, value in response.headers.items()}
    for header_name, expected_value in header_contains.items():
        actual_value = normalized_headers.get(str(header_name).lower(), "")
        if str(expected_value).lower() not in actual_value.lower():
            return None
        matched_headers[str(header_name)] = actual_value
    if matched_headers:
        evidence["headers"] = matched_headers

    if rule.evidence_hint:
        evidence["hint"] = rule.evidence_hint
    evidence["body_excerpt"] = response.body[:500]
    return RuleMatch(rule=rule, url=response.url, evidence=evidence)


def default_rules_dir(project_root: Path | None = None) -> Path:
    root = project_root or Path(__file__).resolve().parents[2]
    return root / "rules"
