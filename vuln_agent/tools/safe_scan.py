from __future__ import annotations

import re
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlencode, urljoin, urlparse, urlunparse
from urllib.request import HTTPRedirectHandler

from vuln_agent.analysis.rules import HttpResponseView, default_rules_dir, load_rules, match_rule
from vuln_agent.safety import RiskLevel, classify_discovered_url
from vuln_agent.safety.scope import AssetScopeStatus
from vuln_agent.tools.base import BaseTool, ToolCallContext, ToolErrorType, ToolResult, ToolSpec
from vuln_agent.tools.recon import decode_body, fetch_url, normalize_url


SENSITIVE_JS_PATTERNS = (
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"(?i)(api[_-]?key|secret|access[_-]?token)\s*[:=]\s*['\"][^'\"]{8,}"),
)
SECURITY_HEADERS = (
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
)


class SafeScanTool(BaseTool):
    spec = ToolSpec(
        name="safe_scan",
        description="Run low-risk exposure and misconfiguration checks against an in-scope target.",
        risk_level=RiskLevel.ACTIVE,
        timeout_seconds=30,
        requires_approval=True,
        active_target_required=True,
    )

    def validate_input(self, raw_input: dict[str, Any]) -> dict[str, Any]:
        url = normalize_url(raw_input)
        rules_dir = str(raw_input.get("rules_dir") or default_rules_dir())
        endpoint_urls = raw_input.get("endpoint_urls", [])
        if not isinstance(endpoint_urls, list):
            endpoint_urls = []
        return {"url": url, "rules_dir": rules_dir, "endpoint_urls": [str(item) for item in endpoint_urls]}

    def run(self, tool_input: dict[str, Any], context: ToolCallContext) -> ToolResult:
        base_url = tool_input["url"]
        findings: list[dict[str, Any]] = []
        observations: list[dict[str, Any]] = []

        try:
            root_response = fetch_response_view(base_url, self.spec.timeout_seconds)
        except ConnectionError as exc:
            return ToolResult.error(ToolErrorType.NETWORK_ERROR, str(exc))

        rules = load_rules(Path(tool_input["rules_dir"]))
        for rule in rules:
            target_url = urljoin(base_url, rule.path)
            try:
                response = fetch_response_view(target_url, self.spec.timeout_seconds)
            except (ConnectionError, TimeoutError):
                continue
            matched = match_rule(rule, response)
            if matched:
                findings.append(
                    {
                        "title": rule.name,
                        "severity": rule.severity,
                        "confidence": rule.confidence,
                        "status": "confirmed" if rule.confidence == "confirmed" else "probable",
                        "url": matched.url,
                        "evidence": matched.evidence,
                    }
                )

        findings.extend(check_missing_security_headers(root_response))
        findings.extend(check_cors_misconfiguration(base_url, self.spec.timeout_seconds))
        endpoint_urls = [
            url
            for url in tool_input["endpoint_urls"]
            if classify_discovered_url(url, context.scope) == AssetScopeStatus.IN_SCOPE
        ]
        findings.extend(check_open_redirects(endpoint_urls, self.spec.timeout_seconds))
        findings.extend(check_sensitive_js(endpoint_urls, self.spec.timeout_seconds))

        observations.append(
            {
                "type": "safe_scan_summary",
                "value": {"target": base_url, "rules_loaded": len(rules), "findings": len(findings)},
                "confidence": 1.0,
            }
        )
        return ToolResult.ok(
            output={"findings": findings, "observations": observations},
            stdout="\n".join(f"{item['severity']} {item['title']} {item.get('url') or ''}" for item in findings),
        )


def fetch_response_view(
    url: str,
    timeout_seconds: int,
    headers: dict[str, str] | None = None,
    follow_redirects: bool = True,
) -> HttpResponseView:
    response = fetch_url_with_headers(url, timeout_seconds, headers or {}, follow_redirects)
    body = decode_body(response.body, response.headers)
    return HttpResponseView(
        url=url,
        status_code=response.status_code,
        headers={key.lower(): value for key, value in response.headers.items()},
        body=body,
    )


def fetch_url_with_headers(
    url: str,
    timeout_seconds: int,
    headers: dict[str, str],
    follow_redirects: bool = True,
) -> Any:
    if not headers and follow_redirects:
        return fetch_url(url, timeout_seconds)
    from urllib.request import Request, build_opener, urlopen
    from urllib.error import HTTPError, URLError
    from vuln_agent.tools.recon import HttpResponseData, USER_AGENT

    request_headers = {"User-Agent": USER_AGENT, **headers}
    request = Request(url, headers=request_headers)
    opener = build_opener(NoRedirectHandler) if not follow_redirects else None
    try:
        response_context = opener.open(request, timeout=timeout_seconds) if opener else urlopen(request, timeout=timeout_seconds)
        with response_context as response:
            return HttpResponseData(response.status, response.headers, response.read(512 * 1024))
    except HTTPError as exc:
        return HttpResponseData(exc.code, exc.headers, exc.read(512 * 1024))
    except TimeoutError:
        raise
    except URLError as exc:
        reason = exc.reason if hasattr(exc, "reason") else exc
        raise ConnectionError(str(reason)) from exc


class NoRedirectHandler(HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        return None


def check_missing_security_headers(response: HttpResponseView) -> list[dict[str, Any]]:
    missing = [header for header in SECURITY_HEADERS if header not in response.headers]
    if not missing:
        return []
    return [
        {
            "title": "Missing common security headers",
            "severity": "low",
            "confidence": "informational",
            "status": "informational",
            "url": response.url,
            "evidence": {"missing_headers": missing, "status_code": response.status_code},
        }
    ]


def check_cors_misconfiguration(url: str, timeout_seconds: int) -> list[dict[str, Any]]:
    try:
        response = fetch_response_view(url, timeout_seconds, {"Origin": "https://evil.example"})
    except (ConnectionError, TimeoutError):
        return []
    allow_origin = response.headers.get("access-control-allow-origin", "")
    allow_credentials = response.headers.get("access-control-allow-credentials", "")
    if allow_origin == "*" or (
        "evil.example" in allow_origin and allow_credentials.lower() == "true"
    ):
        return [
            {
                "title": "Potentially unsafe CORS policy",
                "severity": "medium",
                "confidence": "probable",
                "status": "probable",
                "url": url,
                "evidence": {
                    "access-control-allow-origin": allow_origin,
                    "access-control-allow-credentials": allow_credentials,
                },
            }
        ]
    return []


def check_open_redirects(endpoint_urls: list[str], timeout_seconds: int) -> list[dict[str, Any]]:
    findings = []
    for url in endpoint_urls[:100]:
        parsed = urlparse(url)
        query = parse_qsl(parsed.query, keep_blank_values=True)
        redirect_names = [name for name, _ in query if name.lower() in {"url", "next", "redirect", "return", "callback", "u"}]
        for name in redirect_names[:2]:
            mutated_query = [(key, "https://evil.example") if key == name else (key, value) for key, value in query]
            test_url = urlunparse(parsed._replace(query=urlencode(mutated_query)))
            try:
                response = fetch_response_view(test_url, timeout_seconds, follow_redirects=False)
            except (ConnectionError, TimeoutError):
                continue
            location = response.headers.get("location", "")
            if response.status_code in {301, 302, 303, 307, 308} and "evil.example" in location:
                findings.append(
                    {
                        "title": "Potential open redirect",
                        "severity": "medium",
                        "confidence": "probable",
                        "status": "probable",
                        "url": test_url,
                        "evidence": {"parameter": name, "location": location},
                    }
                )
    return findings


def check_sensitive_js(endpoint_urls: list[str], timeout_seconds: int) -> list[dict[str, Any]]:
    findings = []
    js_urls = [url for url in endpoint_urls if urlparse(url).path.lower().endswith(".js")]
    for url in js_urls[:50]:
        try:
            response = fetch_response_view(url, timeout_seconds)
        except (ConnectionError, TimeoutError):
            continue
        matched = [pattern.pattern for pattern in SENSITIVE_JS_PATTERNS if pattern.search(response.body)]
        if matched:
            findings.append(
                {
                    "title": "Potential sensitive information in JavaScript",
                    "severity": "medium",
                    "confidence": "probable",
                    "status": "probable",
                    "url": url,
                    "evidence": {"patterns": matched, "body_excerpt": response.body[:500]},
                }
            )
    return findings
