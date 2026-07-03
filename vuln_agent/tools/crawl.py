from __future__ import annotations

import json
import os
import re
import importlib.util
from html.parser import HTMLParser
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urljoin, urlparse

from vuln_agent.safety import RiskLevel
from vuln_agent.tools.base import BaseTool, ToolCallContext, ToolErrorType, ToolResult, ToolSpec
from vuln_agent.tools.external import find_executable, run_command
from vuln_agent.tools.recon import decode_body, fetch_url, normalize_url


MAX_CRAWL_ITEMS = 300
MAX_KATANA_ITEMS = 1000
API_PATH_PATTERN = re.compile(
    r"""["'](?P<path>(?:https?://[^"' <>()\\]+|/(?:api|v\d+|graphql|admin|upload|auth|login|logout|oauth|sso|swagger|openapi|student|teacher|user|role|permission|file|download|export)[^"' <>()\\]*|(?:api|v\d+|graphql|admin|upload|auth|login|logout|oauth|sso|student|teacher|user|role|permission|file|download|export)/[^"' <>()\\]*))["']""",
    re.IGNORECASE,
)
FETCH_AXIOS_PATTERN = re.compile(
    r"""(?:fetch|axios(?:\.\w+)?|open)\(\s*["'](?P<path>[^"' <>()\\]+)["']""",
    re.IGNORECASE,
)
ROUTE_PATH_PATTERN = re.compile(
    r"""(?:path|url|api|endpoint)\s*:\s*["'](?P<path>/[^"' <>()\\]+)["']""",
    re.IGNORECASE,
)
SWAGGER_PATHS = (
    "/swagger-ui/",
    "/swagger-ui.html",
    "/swagger/index.html",
    "/api-docs",
    "/v2/api-docs",
    "/v3/api-docs",
    "/openapi.json",
    "/swagger.json",
)


class SiteCrawlTool(BaseTool):
    spec = ToolSpec(
        name="site_crawl",
        description="Fetch one page and extract links, forms, scripts, API paths, and parameters.",
        risk_level=RiskLevel.PASSIVE,
        timeout_seconds=15,
        target_scope_required=True,
    )

    def validate_input(self, raw_input: dict[str, Any]) -> dict[str, Any]:
        url = normalize_url(raw_input)
        return {"url": url}

    def run(self, tool_input: dict[str, Any], context: ToolCallContext) -> ToolResult:
        url = tool_input["url"]
        response = fetch_url(url, self.spec.timeout_seconds)
        body_text = decode_body(response.body, response.headers)
        parsed = ParsedPage.from_html(body_text, url)
        script_result = fetch_script_api_paths(parsed.scripts, url, self.spec.timeout_seconds)
        parsed.api_paths.extend(script_result["paths"])
        parsed.api_contexts.extend(script_result.get("contexts", []))
        output = build_crawl_output(url, response.status_code, parsed)
        output["observations"].append(
            {
                "type": "javascript_api_summary",
                "value": script_result,
                "confidence": 0.85,
            }
        )
        return ToolResult.ok(output=output, stdout="\n".join(item["url"] for item in output["endpoints"]))


class KatanaTool(BaseTool):
    spec = ToolSpec(
        name="katana",
        description="Run ProjectDiscovery katana crawler and parse JSONL output.",
        risk_level=RiskLevel.PASSIVE,
        timeout_seconds=120,
        target_scope_required=True,
    )

    def validate_input(self, raw_input: dict[str, Any]) -> dict[str, Any]:
        url = normalize_url(raw_input)
        depth = int(raw_input.get("depth", 2))
        return {"url": url, "depth": max(1, min(depth, 5))}

    def run(self, tool_input: dict[str, Any], context: ToolCallContext) -> ToolResult:
        executable = find_katana()
        if not executable:
            return ToolResult.error(ToolErrorType.TOOL_MISSING, "ProjectDiscovery katana not found.")

        command = [
            executable,
            "-u",
            tool_input["url"],
            "-jsonl",
            "-d",
            str(tool_input["depth"]),
            "-silent",
        ]
        completed = run_command(command, self.spec.timeout_seconds)
        if completed.returncode != 0:
            return ToolResult.error(
                ToolErrorType.UNKNOWN,
                f"katana exited with code {completed.returncode}",
                stdout=completed.stdout,
                stderr=completed.stderr,
            )
        try:
            parsed = parse_katana_jsonl(completed.stdout)
        except (json.JSONDecodeError, TypeError, ValueError) as exc:
            return ToolResult.error(
                ToolErrorType.PARSER_ERROR,
                str(exc),
                stdout=completed.stdout,
                stderr=completed.stderr,
            )
        return ToolResult.ok(output=parsed, stdout=completed.stdout, stderr=completed.stderr)


class SwaggerProbeTool(BaseTool):
    spec = ToolSpec(
        name="swagger_probe",
        description="Probe common Swagger/OpenAPI documentation paths and record reachable endpoints.",
        risk_level=RiskLevel.PASSIVE,
        timeout_seconds=15,
        target_scope_required=True,
    )

    def validate_input(self, raw_input: dict[str, Any]) -> dict[str, Any]:
        raw_url = str(raw_input.get("url") or "").strip()
        return {"url": raw_url if raw_url.startswith(("http://", "https://")) else normalize_url(raw_input)}

    def run(self, tool_input: dict[str, Any], context: ToolCallContext) -> ToolResult:
        base_url = tool_input["url"]
        endpoints = []
        observations = []
        for path in SWAGGER_PATHS:
            probe_url = urljoin(base_url, path)
            try:
                response = fetch_url(probe_url, self.spec.timeout_seconds)
            except (ConnectionError, TimeoutError):
                continue
            body_text = decode_body(response.body[:4096], response.headers)
            if response.status_code in {200, 401, 403} or looks_like_openapi(body_text):
                endpoints.append(
                    {
                        "method": "GET",
                        "url": probe_url,
                        "status_code": response.status_code,
                    }
                )
                observations.append(
                    {
                        "type": "swagger_openapi",
                        "value": {
                            "url": probe_url,
                            "status_code": response.status_code,
                            "matched": looks_like_openapi(body_text),
                        },
                        "confidence": 0.8 if looks_like_openapi(body_text) else 0.5,
                    }
                )
        return ToolResult.ok(
            output={"endpoints": endpoints, "observations": observations},
            stdout="\n".join(endpoint["url"] for endpoint in endpoints),
        )


class PlaywrightCrawlerTool(BaseTool):
    spec = ToolSpec(
        name="playwright_crawl",
        description="Render a page with Playwright and extract dynamic links, forms, scripts, and API paths.",
        risk_level=RiskLevel.PASSIVE,
        timeout_seconds=30,
        target_scope_required=True,
    )

    def validate_input(self, raw_input: dict[str, Any]) -> dict[str, Any]:
        return {"url": normalize_url(raw_input)}

    def run(self, tool_input: dict[str, Any], context: ToolCallContext) -> ToolResult:
        if importlib.util.find_spec("playwright") is None:
            return ToolResult.error(
                ToolErrorType.TOOL_MISSING,
                "Python package playwright is not installed.",
            )
        try:
            html = render_with_playwright(tool_input["url"], self.spec.timeout_seconds)
        except Exception as exc:
            return ToolResult.error(ToolErrorType.UNKNOWN, str(exc))
        parsed = ParsedPage.from_html(html, tool_input["url"])
        output = build_crawl_output(tool_input["url"], 200, parsed)
        return ToolResult.ok(output=output, stdout="\n".join(item["url"] for item in output["endpoints"]))


class ParsedPage(HTMLParser):
    def __init__(self, base_url: str) -> None:
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self.title: str | None = None
        self.links: list[str] = []
        self.scripts: list[str] = []
        self.forms: list[dict[str, Any]] = []
        self.control_texts: list[str] = []
        self.api_paths: list[str] = []
        self.api_contexts: list[dict[str, Any]] = []
        self._current_form: dict[str, Any] | None = None
        self._capture_tag: str | None = None
        self._capture_text: list[str] = []

    @classmethod
    def from_html(cls, html: str, base_url: str) -> "ParsedPage":
        parser = cls(base_url)
        parser.feed(html)
        parser.close()
        parser.api_contexts = extract_api_path_contexts(html, base_url, base_url)
        parser.api_paths = [item["url"] for item in parser.api_contexts]
        return parser

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag = tag.lower()
        attributes = {key.lower(): value for key, value in attrs}
        if tag == "title":
            self._capture_tag = "title"
            self._capture_text = []
        elif tag == "button":
            self._capture_tag = "button"
            self._capture_text = []
            value = clean_text(attributes.get("value"))
            if value:
                append_text(self.control_texts, value)
                if self._current_form is not None:
                    append_text(self._current_form.setdefault("buttons", []), value)
        elif tag == "a" and attributes.get("href"):
            self.links.append(urljoin(self.base_url, str(attributes["href"])))
        elif tag == "script" and attributes.get("src"):
            self.scripts.append(urljoin(self.base_url, str(attributes["src"])))
        elif tag == "form":
            method = str(attributes.get("method") or "GET").upper()
            action = urljoin(self.base_url, str(attributes.get("action") or self.base_url))
            self._current_form = {"method": method, "url": action, "parameters": [], "buttons": []}
        elif tag in {"input", "textarea", "select", "button"} and self._current_form is not None:
            name = attributes.get("name")
            if name:
                self._current_form["parameters"].append(
                    {
                        "name": str(name),
                        "location": "query" if self._current_form["method"] == "GET" else "body",
                        "sample_value": attributes.get("value"),
                        "inferred_type": infer_parameter_type(str(name), attributes.get("type")),
                        "field_type": attributes.get("type") or tag,
                        "placeholder": clean_text(attributes.get("placeholder")),
                        "label": clean_text(
                            attributes.get("aria-label")
                            or attributes.get("title")
                            or attributes.get("placeholder")
                        ),
                    }
                )
            if tag == "input" and str(attributes.get("type") or "").lower() in {"submit", "button", "reset"}:
                text = clean_text(attributes.get("value"))
                if text:
                    append_text(self.control_texts, text)
                    append_text(self._current_form.setdefault("buttons", []), text)

    def handle_data(self, data: str) -> None:
        if self._capture_tag is not None:
            self._capture_text.append(data)

    def handle_endtag(self, tag: str) -> None:
        tag = tag.lower()
        if tag == "title" and self._capture_tag == "title":
            self.title = clean_text(" ".join(self._capture_text)) or self.title
            self._capture_tag = None
            self._capture_text = []
        elif tag == "button" and self._capture_tag == "button":
            text = clean_text(" ".join(self._capture_text))
            if text:
                append_text(self.control_texts, text)
                if self._current_form is not None:
                    append_text(self._current_form.setdefault("buttons", []), text)
            self._capture_tag = None
            self._capture_text = []
        elif tag == "form" and self._current_form is not None:
            self.forms.append(self._current_form)
            self._current_form = None


def build_crawl_output(url: str, status_code: int, parsed: ParsedPage) -> dict[str, Any]:
    endpoints: list[dict[str, Any]] = [{"method": "GET", "url": url, "status_code": status_code}]
    parameters: list[dict[str, Any]] = []

    for link in unique_items(parsed.links + parsed.scripts + parsed.api_paths)[:MAX_CRAWL_ITEMS]:
        endpoints.append({"method": "GET", "url": link, "status_code": None})
        parameters.extend(extract_query_parameters(link))

    for form in parsed.forms[:MAX_CRAWL_ITEMS]:
        form_url = str(form["url"])
        method = str(form["method"])
        endpoints.append({"method": method, "url": form_url, "status_code": None})
        parameters.extend(
            {
                "url": form_url,
                "method": method,
                **parameter,
            }
            for parameter in form["parameters"]
        )

    return {
        "endpoints": endpoints,
        "parameters": parameters,
        "observations": [
            {
                "type": "crawl_summary",
                "value": {
                    "url": url,
                    "title": parsed.title,
                    "links": parsed.links[:MAX_CRAWL_ITEMS],
                    "scripts": parsed.scripts[:MAX_CRAWL_ITEMS],
                    "forms": parsed.forms[:MAX_CRAWL_ITEMS],
                    "control_texts": parsed.control_texts[:MAX_CRAWL_ITEMS],
                    "api_paths": parsed.api_paths[:MAX_CRAWL_ITEMS],
                    "api_contexts": parsed.api_contexts[:MAX_CRAWL_ITEMS],
                },
                "confidence": 0.9,
            }
        ],
    }


def parse_katana_jsonl(output: str, max_items: int = MAX_KATANA_ITEMS) -> dict[str, Any]:
    endpoints: list[dict[str, Any]] = []
    parameters: list[dict[str, Any]] = []
    observations: list[dict[str, Any]] = []
    skipped_lines = 0
    total_lines = 0
    truncated_lines = 0
    for line in output.splitlines():
        if not line.strip():
            continue
        total_lines += 1
        if len(endpoints) >= max_items:
            truncated_lines += 1
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            skipped_lines += 1
            continue
        url = str(item.get("request", {}).get("endpoint") or item.get("url") or "").strip()
        if not url:
            continue
        method = str(item.get("request", {}).get("method") or item.get("method") or "GET").upper()
        status_code = item.get("response", {}).get("status_code") or item.get("status_code")
        endpoints.append({"method": method, "url": url, "status_code": status_code})
        parameters.extend(extract_query_parameters(url, method=method))
        if len(observations) < max_items:
            observations.append({"type": "katana_endpoint", "value": item, "confidence": 0.85})
    if skipped_lines:
        observations.append(
            {
                "type": "katana_parse_warning",
                "value": {"skipped_lines": skipped_lines},
                "confidence": 1.0,
            }
        )
    if truncated_lines:
        observations.append(
            {
                "type": "katana_truncated",
                "value": {
                    "total_lines": total_lines,
                    "persisted_endpoints": len(endpoints),
                    "truncated_lines": truncated_lines,
                    "max_items": max_items,
                },
                "confidence": 1.0,
            }
        )
    return {"endpoints": endpoints, "parameters": parameters, "observations": observations}


def extract_query_parameters(url: str, method: str = "GET") -> list[dict[str, Any]]:
    parsed = urlparse(url)
    return [
        {
            "url": url,
            "method": method,
            "name": name,
            "location": "query",
            "sample_value": value,
            "inferred_type": infer_parameter_type(name),
        }
        for name, value in parse_qsl(parsed.query, keep_blank_values=True)
    ]


def extract_api_paths(html: str, base_url: str) -> list[str]:
    return [item["url"] for item in extract_api_path_contexts(html, base_url, base_url)]


def extract_api_path_contexts(text: str, base_url: str, source_url: str) -> list[dict[str, Any]]:
    contexts: list[dict[str, Any]] = []
    for pattern in (API_PATH_PATTERN, FETCH_AXIOS_PATTERN, ROUTE_PATH_PATTERN):
        for match in pattern.finditer(text):
            raw_path = match.group("path")
            contexts.append(
                {
                    "url": normalize_discovered_path(raw_path, base_url),
                    "source": source_url,
                    "call": infer_js_call(pattern, match),
                    "snippet": compact_snippet(text, match.start(), match.end()),
                }
            )
    return unique_api_contexts(contexts)


def fetch_script_api_paths(script_urls: list[str], base_url: str, timeout_seconds: int) -> dict[str, Any]:
    parsed_base = urlparse(base_url)
    paths: list[str] = []
    contexts: list[dict[str, Any]] = []
    scripts_checked = 0
    scripts_failed = 0
    for script_url in unique_items(script_urls)[:20]:
        parsed_script = urlparse(script_url)
        if parsed_script.hostname != parsed_base.hostname:
            continue
        scripts_checked += 1
        try:
            response = fetch_url(script_url, timeout_seconds)
        except (ConnectionError, TimeoutError):
            scripts_failed += 1
            continue
        body_text = decode_body(response.body, response.headers)
        extracted_contexts = extract_api_path_contexts(body_text, base_url, script_url)
        contexts.extend(extracted_contexts)
        paths.extend(item["url"] for item in extracted_contexts)
    unique_paths = unique_items(paths)
    return {
        "scripts_seen": len(unique_items(script_urls)),
        "scripts_checked": scripts_checked,
        "scripts_failed": scripts_failed,
        "paths": unique_paths[:MAX_CRAWL_ITEMS],
        "contexts": unique_api_contexts(contexts)[:MAX_CRAWL_ITEMS],
        "truncated": len(unique_paths) > MAX_CRAWL_ITEMS,
    }


def looks_like_openapi(body_text: str) -> bool:
    lowered = body_text[:4096].lower()
    return any(token in lowered for token in ("openapi", "swagger", "\"paths\"", "swagger-ui"))


def render_with_playwright(url: str, timeout_seconds: int) -> str:
    from playwright.sync_api import TimeoutError as PlaywrightTimeoutError
    from playwright.sync_api import sync_playwright

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(headless=True)
        try:
            page = browser.new_page()
            try:
                page.goto(url, wait_until="networkidle", timeout=timeout_seconds * 1000)
            except PlaywrightTimeoutError:
                # 一些站点存在长连接或轮询请求，networkidle 会误判为一直未完成。
                page.goto(url, wait_until="domcontentloaded", timeout=max(10, timeout_seconds // 2) * 1000)
                page.wait_for_timeout(1500)
            return page.content()
        finally:
            browser.close()


def infer_parameter_type(name: str, html_type: str | None = None) -> str:
    lowered = name.lower()
    if html_type in {"file"} or any(token in lowered for token in ("file", "upload", "avatar")):
        return "file"
    if any(token in lowered for token in ("id", "uid", "user", "order", "account")):
        return "id_object"
    if any(token in lowered for token in ("url", "redirect", "next", "return", "callback")):
        return "url"
    if any(token in lowered for token in ("q", "query", "search", "keyword")):
        return "search"
    if any(token in lowered for token in ("token", "key", "secret")):
        return "secret"
    return html_type or "string"


def unique_items(values: list[str]) -> list[str]:
    seen = set()
    unique = []
    for value in values:
        cleaned = value.strip()
        if not cleaned or cleaned.startswith(("mailto:", "tel:", "javascript:")):
            continue
        if cleaned in seen:
            continue
        seen.add(cleaned)
        unique.append(cleaned)
    return unique


def unique_api_contexts(values: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen = set()
    unique = []
    for value in values:
        key = (value.get("url"), value.get("source"), value.get("call"))
        if not value.get("url") or key in seen:
            continue
        seen.add(key)
        unique.append(value)
    return unique


def append_text(items: list[str], value: str) -> None:
    if value and value not in items:
        items.append(value)


def clean_text(value: Any) -> str:
    return re.sub(r"\s+", " ", str(value or "")).strip()


def compact_snippet(text: str, start: int, end: int, radius: int = 90) -> str:
    return clean_text(text[max(0, start - radius): min(len(text), end + radius)])


def infer_js_call(pattern: re.Pattern[str], match: re.Match[str]) -> str:
    snippet = match.group(0).lower()
    if pattern is FETCH_AXIOS_PATTERN:
        if "axios" in snippet:
            return "axios"
        if "fetch" in snippet:
            return "fetch"
        if "open" in snippet:
            return "xhr_open"
    if pattern is ROUTE_PATH_PATTERN:
        return "route_config"
    return "string_literal"


def normalize_discovered_path(path: str, base_url: str) -> str:
    cleaned = path.strip()
    if cleaned.startswith(("http://", "https://")):
        return cleaned
    return urljoin(base_url, cleaned if cleaned.startswith("/") else f"/{cleaned}")


def find_katana() -> str | None:
    configured = os.getenv("KATANA_PATH")
    if configured and Path(configured).is_file():
        return configured
    bundled = Path("D:/ctf/tools/web/projectdiscovery/katana/katana.exe")
    if bundled.is_file():
        return str(bundled)
    return find_executable("katana")
