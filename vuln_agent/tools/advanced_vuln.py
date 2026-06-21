from __future__ import annotations

import base64
import json
import re
import time
from dataclasses import dataclass
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qsl, urlencode, urljoin, urlparse, urlunparse
from urllib.request import Request, urlopen

from vuln_agent.safety import RiskLevel, classify_discovered_url
from vuln_agent.safety.scope import AssetScopeStatus
from vuln_agent.tools.base import BaseTool, ToolCallContext, ToolErrorType, ToolResult, ToolSpec
from vuln_agent.tools.recon import USER_AGENT, decode_body, normalize_url


SSRF_PARAM_NAMES = {
    "url", "uri", "link", "target", "dest", "destination", "redirect", "next",
    "callback", "webhook", "avatar", "image", "import", "feed", "proxy", "path",
}
REDIRECT_PARAM_NAMES = {"url", "next", "redirect", "return", "return_url", "callback", "continue", "u"}
SQLI_ERROR_PATTERNS = (
    re.compile(r"(?i)(sql syntax|mysql|mariadb|postgres|sqlite|ora-\d+|odbc|jdbc|syntax error)"),
    re.compile(r"(?i)(unclosed quotation|unterminated string|you have an error in your sql)"),
)
UPLOAD_PATH_TOKENS = ("upload", "avatar", "file", "media", "attachment", "import")
SENSITIVE_OPENAPI_TOKENS = (
    "admin", "internal", "debug", "token", "secret", "password", "export",
    "import", "backup", "config", "user", "role", "permission",
)


@dataclass(frozen=True)
class SimpleResponse:
    url: str
    status_code: int
    headers: dict[str, str]
    body: str


class AdvancedVulnScanTool(BaseTool):
    spec = ToolSpec(
        name="advanced_vuln_scan",
        description="Run low-risk practical checks for SSRF, upload surfaces, SQLi/XSS reflection, GraphQL, JWT, CORS, Host header, cache poisoning, redirects, and sensitive API routes.",
        risk_level=RiskLevel.ACTIVE,
        timeout_seconds=35,
        requires_approval=True,
        active_target_required=True,
    )

    def validate_input(self, raw_input: dict[str, Any]) -> dict[str, Any]:
        url = normalize_url(raw_input)
        endpoint_urls = raw_input.get("endpoint_urls", [])
        if not isinstance(endpoint_urls, list):
            endpoint_urls = []
        return {
            "url": url,
            "endpoint_urls": [str(item) for item in endpoint_urls],
            "max_endpoints": int(raw_input.get("max_endpoints", 80)),
        }

    def run(self, tool_input: dict[str, Any], context: ToolCallContext) -> ToolResult:
        targets = select_targets(tool_input, context)
        findings: list[dict[str, Any]] = []
        observations: list[dict[str, Any]] = []
        findings.extend(check_deep_cors(tool_input["url"], self.spec.timeout_seconds))
        findings.extend(check_host_header(tool_input["url"], self.spec.timeout_seconds))
        findings.extend(check_graphql(tool_input["url"], targets, self.spec.timeout_seconds))
        findings.extend(check_jwt_profiles(context))
        for url in targets[: tool_input["max_endpoints"]]:
            findings.extend(check_ssrf_params(url, self.spec.timeout_seconds))
            findings.extend(check_upload_surface(url))
            findings.extend(check_low_risk_sqli_xss(url, self.spec.timeout_seconds))
            findings.extend(check_redirect_chain(url, self.spec.timeout_seconds))
            findings.extend(check_cache_poisoning(url, self.spec.timeout_seconds))
            findings.extend(check_sensitive_api_route(url))
        observations.append(
            {
                "type": "advanced_vuln_scan_summary",
                "value": {
                    "target": tool_input["url"],
                    "endpoints_considered": len(targets),
                    "findings": len(findings),
                },
                "confidence": 1.0,
            }
        )
        return ToolResult.ok(
            output={"findings": findings, "observations": observations},
            stdout="\n".join(f"{item['severity']} {item['title']} {item.get('url')}" for item in findings),
        )


def select_targets(tool_input: dict[str, Any], context: ToolCallContext) -> list[str]:
    candidates = [tool_input["url"], *tool_input["endpoint_urls"]]
    seen = set()
    targets = []
    for url in candidates:
        if url in seen:
            continue
        seen.add(url)
        if classify_discovered_url(url, context.scope) == AssetScopeStatus.IN_SCOPE:
            targets.append(url)
    return targets


def check_ssrf_params(url: str, timeout: int) -> list[dict[str, Any]]:
    parsed = urlparse(url)
    query = parse_qsl(parsed.query, keep_blank_values=True)
    findings = []
    for name, _ in query:
        if name.lower() not in SSRF_PARAM_NAMES:
            continue
        marker = f"vuln-agent-ssrf-{int(time.time())}"
        payload = f"http://127.0.0.1/{marker}"
        test_url = mutate_query(parsed, query, name, payload)
        try:
            response = http_request(test_url, timeout)
        except (ConnectionError, TimeoutError):
            continue
        if marker in response.body or "127.0.0.1" in response.body or response.status_code in {400, 502, 504}:
            findings.append(
                finding(
                    "Potential SSRF sink parameter",
                    "medium",
                    "probable",
                    test_url,
                    {
                        "check": "ssrf_parameter_probe",
                        "parameter": name,
                        "payload": payload,
                        "status_code": response.status_code,
                        "body_excerpt": response.body[:300],
                    },
                )
            )
    return findings


def check_upload_surface(url: str) -> list[dict[str, Any]]:
    parsed = urlparse(url)
    lowered = parsed.path.lower()
    query_names = {name.lower() for name, _ in parse_qsl(parsed.query)}
    if any(token in lowered for token in UPLOAD_PATH_TOKENS) or query_names & {"filename", "file", "avatar"}:
        return [
            finding(
                "Potential file upload surface",
                "low",
                "informational",
                url,
                {
                    "check": "file_upload_surface",
                    "path": parsed.path,
                    "query_parameters": sorted(query_names),
                    "verification_hint": "Use an authorized upload test with benign files and verify extension/content-type handling.",
                },
            )
        ]
    return []


def check_low_risk_sqli_xss(url: str, timeout: int) -> list[dict[str, Any]]:
    parsed = urlparse(url)
    query = parse_qsl(parsed.query, keep_blank_values=True)
    findings = []
    for name, value in query[:8]:
        marker = "vulnAgentXss"
        xss_url = mutate_query(parsed, query, name, f"{value}{marker}")
        try:
            xss_response = http_request(xss_url, timeout)
        except (ConnectionError, TimeoutError):
            continue
        if marker in xss_response.body:
            findings.append(
                finding(
                    "Potential reflected XSS sink",
                    "medium",
                    "probable",
                    xss_url,
                    {"check": "xss_reflection_probe", "parameter": name, "marker": marker},
                )
            )
        sqli_url = mutate_query(parsed, query, name, f"{value}'")
        try:
            sqli_response = http_request(sqli_url, timeout)
        except (ConnectionError, TimeoutError):
            continue
        matched = [pattern.pattern for pattern in SQLI_ERROR_PATTERNS if pattern.search(sqli_response.body[:20000])]
        if matched:
            findings.append(
                finding(
                    "Potential SQL error disclosure",
                    "medium",
                    "probable",
                    sqli_url,
                    {
                        "check": "sqli_error_probe",
                        "parameter": name,
                        "patterns": matched,
                        "status_code": sqli_response.status_code,
                    },
                )
            )
    return findings


def check_graphql(base_url: str, endpoint_urls: list[str], timeout: int) -> list[dict[str, Any]]:
    candidates = {urljoin(base_url, "/graphql")}
    candidates.update(url for url in endpoint_urls if "graphql" in urlparse(url).path.lower())
    findings = []
    body = json.dumps({"query": "{ __schema { queryType { name } } }"}).encode("utf-8")
    for url in candidates:
        try:
            response = http_request(
                url,
                timeout,
                method="POST",
                headers={"Content-Type": "application/json"},
                data=body,
            )
        except (ConnectionError, TimeoutError):
            continue
        if "__schema" in response.body or "queryType" in response.body:
            findings.append(
                finding(
                    "GraphQL introspection appears enabled",
                    "medium",
                    "probable",
                    url,
                    {"check": "graphql_introspection", "status_code": response.status_code},
                )
            )
    return findings


def check_jwt_profiles(context: ToolCallContext) -> list[dict[str, Any]]:
    findings = []
    profiles = context.auth_profiles or {}
    for profile in profiles.values():
        for header_value in getattr(profile, "headers", {}).values():
            token = extract_bearer_token(str(header_value))
            if not token:
                continue
            jwt_info = decode_jwt(token)
            if not jwt_info:
                continue
            header = jwt_info["header"]
            payload = jwt_info["payload"]
            alg = str(header.get("alg", "")).lower()
            if alg in {"none", ""}:
                findings.append(finding("JWT uses unsafe alg none", "high", "probable", "", {"check": "jwt_alg_none", "profile": profile.name}))
            if any(key in payload for key in ("role", "is_admin", "admin", "permissions")):
                findings.append(
                    finding(
                        "JWT contains client-visible authorization claims",
                        "low",
                        "informational",
                        "",
                        {"check": "jwt_authorization_claims", "profile": profile.name, "claims": sorted(payload)},
                    )
                )
            exp = payload.get("exp")
            if isinstance(exp, int) and exp < int(time.time()):
                findings.append(finding("JWT token is expired", "low", "informational", "", {"check": "jwt_expired", "profile": profile.name, "exp": exp}))
    return findings


def check_deep_cors(url: str, timeout: int) -> list[dict[str, Any]]:
    findings = []
    for origin in ("https://evil.example", "null"):
        try:
            response = http_request(url, timeout, headers={"Origin": origin})
        except (ConnectionError, TimeoutError):
            continue
        allow_origin = response.headers.get("access-control-allow-origin", "")
        allow_credentials = response.headers.get("access-control-allow-credentials", "")
        if allow_origin in {"*", origin} and allow_credentials.lower() == "true":
            findings.append(
                finding(
                    "Credentialed CORS trusts untrusted origin",
                    "high" if origin == "null" else "medium",
                    "probable",
                    url,
                    {
                        "check": "deep_cors_probe",
                        "origin": origin,
                        "access-control-allow-origin": allow_origin,
                        "access-control-allow-credentials": allow_credentials,
                    },
                )
            )
    return findings


def check_host_header(url: str, timeout: int) -> list[dict[str, Any]]:
    try:
        response = http_request(
            url,
            timeout,
            headers={"X-Forwarded-Host": "evil.example", "X-Host": "evil.example"},
            follow_redirects=False,
        )
    except (ConnectionError, TimeoutError):
        return []
    location = response.headers.get("location", "")
    if "evil.example" in location or "evil.example" in response.body:
        return [
            finding(
                "Potential Host header injection",
                "medium",
                "probable",
                url,
                {"check": "host_header_injection", "location": location, "body_reflected": "evil.example" in response.body},
            )
        ]
    return []


def check_cache_poisoning(url: str, timeout: int) -> list[dict[str, Any]]:
    marker = f"cache-poison-{int(time.time())}"
    try:
        response = http_request(url, timeout, headers={"X-Forwarded-Host": marker, "X-Original-URL": f"/{marker}"})
    except (ConnectionError, TimeoutError):
        return []
    if marker in response.body or marker in response.headers.get("location", ""):
        return [
            finding(
                "Potential cache poisoning header reflection",
                "medium",
                "probable",
                url,
                {"check": "cache_poisoning_header_reflection", "marker": marker, "status_code": response.status_code},
            )
        ]
    return []


def check_redirect_chain(url: str, timeout: int) -> list[dict[str, Any]]:
    parsed = urlparse(url)
    query = parse_qsl(parsed.query, keep_blank_values=True)
    findings = []
    for name, _ in query:
        if name.lower() not in REDIRECT_PARAM_NAMES:
            continue
        test_url = mutate_query(parsed, query, name, "https://evil.example/redirected")
        try:
            response = http_request(test_url, timeout, follow_redirects=False)
        except (ConnectionError, TimeoutError):
            continue
        location = response.headers.get("location", "")
        if response.status_code in {301, 302, 303, 307, 308} and "evil.example" in location:
            findings.append(
                finding(
                    "Potential unsafe redirect chain",
                    "medium",
                    "probable",
                    test_url,
                    {"check": "redirect_chain_probe", "parameter": name, "location": location},
                )
            )
    return findings


def check_sensitive_api_route(url: str) -> list[dict[str, Any]]:
    path = urlparse(url).path.lower()
    matched = [token for token in SENSITIVE_OPENAPI_TOKENS if token in path]
    if matched:
        return [
            finding(
                "Sensitive API route requires authorization review",
                "low",
                "informational",
                url,
                {"check": "sensitive_api_route", "matched_tokens": matched},
            )
        ]
    return []


def mutate_query(parsed: Any, query: list[tuple[str, str]], name: str, value: str) -> str:
    mutated = [(key, value if key == name else item_value) for key, item_value in query]
    return urlunparse(parsed._replace(query=urlencode(mutated)))


def http_request(
    url: str,
    timeout: int,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    data: bytes | None = None,
    follow_redirects: bool = True,
) -> SimpleResponse:
    opener = None
    if not follow_redirects:
        from urllib.request import HTTPRedirectHandler, build_opener

        class NoRedirect(HTTPRedirectHandler):
            def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
                return None

        opener = build_opener(NoRedirect)
    request = Request(url, data=data, method=method, headers={"User-Agent": USER_AGENT, **(headers or {})})
    try:
        response_context = opener.open(request, timeout=timeout) if opener else urlopen(request, timeout=timeout)
        with response_context as response:
            raw = response.read(512 * 1024)
            return SimpleResponse(
                url=url,
                status_code=response.status,
                headers={key.lower(): value for key, value in response.headers.items()},
                body=decode_body(raw, response.headers),
            )
    except HTTPError as exc:
        return SimpleResponse(
            url=url,
            status_code=exc.code,
            headers={key.lower(): value for key, value in exc.headers.items()},
            body=decode_body(exc.read(512 * 1024), exc.headers),
        )
    except TimeoutError:
        raise
    except URLError as exc:
        reason = exc.reason if hasattr(exc, "reason") else exc
        raise ConnectionError(str(reason)) from exc


def extract_bearer_token(value: str) -> str | None:
    match = re.search(r"Bearer\s+([A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*)", value)
    return match.group(1) if match else None


def decode_jwt(token: str) -> dict[str, Any] | None:
    parts = token.split(".")
    if len(parts) != 3:
        return None
    try:
        header = json.loads(base64url_decode(parts[0]))
        payload = json.loads(base64url_decode(parts[1]))
    except (ValueError, json.JSONDecodeError):
        return None
    if not isinstance(header, dict) or not isinstance(payload, dict):
        return None
    return {"header": header, "payload": payload}


def base64url_decode(value: str) -> str:
    padding = "=" * (-len(value) % 4)
    return base64.urlsafe_b64decode((value + padding).encode("ascii")).decode("utf-8", errors="replace")


def finding(title: str, severity: str, status: str, url: str, evidence: dict[str, Any]) -> dict[str, Any]:
    result = {
        "title": title,
        "severity": severity,
        "confidence": status,
        "status": status,
        "url": url,
        "evidence": evidence,
    }
    return result
