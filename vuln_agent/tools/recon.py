from __future__ import annotations

import re
import socket
import ssl
import subprocess
import shutil
from datetime import datetime
from email.message import Message
from http.client import HTTPResponse
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urljoin, urlparse
from urllib.request import Request, urlopen

from vuln_agent.analysis.json_schema import infer_json_schema_summary
from vuln_agent.safety import RiskLevel
from vuln_agent.tools.base import BaseTool, ToolCallContext, ToolErrorType, ToolResult, ToolSpec


DEFAULT_TIMEOUT_SECONDS = 10
USER_AGENT = "vuln-agent/0.1 authorized-security-recon"
TITLE_PATTERN = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)


class WebProbeTool(BaseTool):
    spec = ToolSpec(
        name="web_probe",
        description="Fetch a URL and extract status, title, headers, and basic service metadata.",
        risk_level=RiskLevel.PASSIVE,
        timeout_seconds=DEFAULT_TIMEOUT_SECONDS,
        target_scope_required=True,
    )

    def validate_input(self, raw_input: dict[str, Any]) -> dict[str, Any]:
        url = normalize_url(raw_input)
        return {"url": url}

    def run(self, tool_input: dict[str, Any], context: ToolCallContext) -> ToolResult:
        url = tool_input["url"]
        response = fetch_url(url, self.spec.timeout_seconds)
        body_text = decode_body(response.body, response.headers)
        title = extract_title(body_text)
        parsed = urlparse(url)
        server = response.headers.get("server")
        content_type = response.headers.get("content-type")
        response_schema = infer_json_schema_summary(body_text) if looks_like_json_response(content_type, body_text) else None
        output = {
            "assets": [
                {
                    "host": parsed.hostname,
                    "scheme": parsed.scheme,
                    "port": parsed.port,
                    "service": "http",
                    "title": title,
                    "tech": {
                        "server": server,
                        "content_type": content_type,
                    },
                    "url": url,
                }
            ],
            "endpoints": [
                {
                    "method": "GET",
                    "url": url,
                    "status_code": response.status_code,
                }
            ],
            "observations": [
                {
                    "type": "web_probe",
                    "value": {
                        "url": url,
                        "status_code": response.status_code,
                        "title": title,
                        "server": server,
                        "content_type": content_type,
                        "headers": dict(response.headers.items()),
                        "response_schema": response_schema,
                    },
                    "confidence": 1.0,
                }
            ],
        }
        stdout = (
            f"url: {url}\n"
            f"status_code: {response.status_code}\n"
            f"title: {title or '-'}\n"
            f"server: {server or '-'}\n"
        )
        return ToolResult.ok(output=output, stdout=stdout)


class DnsProbeTool(BaseTool):
    spec = ToolSpec(
        name="dns_probe",
        description="Resolve host A/AAAA records with the system resolver.",
        risk_level=RiskLevel.PASSIVE,
        timeout_seconds=DEFAULT_TIMEOUT_SECONDS,
        target_scope_required=True,
    )

    def validate_input(self, raw_input: dict[str, Any]) -> dict[str, Any]:
        host = raw_input.get("host")
        if not host:
            url = raw_input.get("url") or raw_input.get("target")
            host = urlparse(str(url)).hostname if url else None
        if not host:
            raise ValueError("host, url, or target is required.")
        normalized_host = str(host).strip().lower().rstrip(".")
        scheme = str(raw_input.get("scheme", "https")).strip() or "https"
        return {"host": normalized_host, "target": f"{scheme}://{normalized_host}"}

    def run(self, tool_input: dict[str, Any], context: ToolCallContext) -> ToolResult:
        host = tool_input["host"]
        try:
            address_info = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        except socket.gaierror as exc:
            return ToolResult.error(ToolErrorType.NETWORK_ERROR, str(exc))
        addresses = sorted({item[4][0] for item in address_info})
        cname = resolve_cname(host)
        mx_records = resolve_mx(host, self.spec.timeout_seconds)
        output = {
            "assets": [{"host": host, "ip": address, "service": "dns"} for address in addresses],
            "observations": [
                {
                    "type": "dns_resolution",
                    "value": {
                        "host": host,
                        "addresses": addresses,
                        "cname": cname,
                        "mx": mx_records,
                    },
                    "confidence": 1.0,
                }
            ],
        }
        stdout = (
            f"{host}\n"
            f"A/AAAA: {', '.join(addresses) or '-'}\n"
            f"CNAME: {cname or '-'}\n"
            f"MX: {', '.join(record['exchange'] for record in mx_records) or '-'}\n"
        )
        return ToolResult.ok(output=output, stdout=stdout)


class RobotsProbeTool(BaseTool):
    spec = ToolSpec(
        name="robots_probe",
        description="Fetch robots.txt and summarize discovered directives.",
        risk_level=RiskLevel.PASSIVE,
        timeout_seconds=DEFAULT_TIMEOUT_SECONDS,
        target_scope_required=True,
    )

    def validate_input(self, raw_input: dict[str, Any]) -> dict[str, Any]:
        return {"url": urljoin(normalize_url(raw_input), "/robots.txt")}

    def run(self, tool_input: dict[str, Any], context: ToolCallContext) -> ToolResult:
        url = tool_input["url"]
        response = fetch_url(url, self.spec.timeout_seconds)
        body_text = decode_body(response.body, response.headers)
        directives = parse_robots(body_text)
        output = {
            "endpoints": [{"method": "GET", "url": url, "status_code": response.status_code}],
            "observations": [
                {
                    "type": "robots_txt",
                    "value": {"url": url, "status_code": response.status_code, **directives},
                    "confidence": 0.9,
                }
            ],
        }
        return ToolResult.ok(output=output, stdout=body_text[:4000])


class SitemapProbeTool(BaseTool):
    spec = ToolSpec(
        name="sitemap_probe",
        description="Fetch sitemap.xml and extract listed URLs.",
        risk_level=RiskLevel.PASSIVE,
        timeout_seconds=DEFAULT_TIMEOUT_SECONDS,
        target_scope_required=True,
    )

    def validate_input(self, raw_input: dict[str, Any]) -> dict[str, Any]:
        return {"url": urljoin(normalize_url(raw_input), "/sitemap.xml")}

    def run(self, tool_input: dict[str, Any], context: ToolCallContext) -> ToolResult:
        url = tool_input["url"]
        response = fetch_url(url, self.spec.timeout_seconds)
        body_text = decode_body(response.body, response.headers)
        urls = re.findall(r"<loc>\s*(.*?)\s*</loc>", body_text, flags=re.IGNORECASE | re.DOTALL)
        endpoints = [
            {"method": "GET", "url": item.strip(), "status_code": None}
            for item in urls[:200]
            if item.strip()
        ]
        output = {
            "endpoints": [{"method": "GET", "url": url, "status_code": response.status_code}]
            + endpoints,
            "observations": [
                {
                    "type": "sitemap_xml",
                    "value": {"url": url, "status_code": response.status_code, "urls": urls[:200]},
                    "confidence": 0.9,
                }
            ],
        }
        return ToolResult.ok(output=output, stdout="\n".join(urls[:200]))


class TlsProbeTool(BaseTool):
    spec = ToolSpec(
        name="tls_probe",
        description="Collect certificate subject, issuer, and validity for HTTPS targets.",
        risk_level=RiskLevel.PASSIVE,
        timeout_seconds=DEFAULT_TIMEOUT_SECONDS,
        target_scope_required=True,
    )

    def validate_input(self, raw_input: dict[str, Any]) -> dict[str, Any]:
        url = normalize_url(raw_input)
        parsed = urlparse(url)
        if parsed.scheme != "https":
            raise ValueError("tls_probe requires an https URL.")
        return {"url": url, "host": parsed.hostname, "port": parsed.port or 443}

    def run(self, tool_input: dict[str, Any], context: ToolCallContext) -> ToolResult:
        host = tool_input["host"]
        port = int(tool_input["port"])
        try:
            certificate = fetch_certificate(host, port, self.spec.timeout_seconds)
        except OSError as exc:
            return ToolResult.error(ToolErrorType.NETWORK_ERROR, str(exc))

        not_after = certificate.get("notAfter")
        days_until_expiry = None
        if isinstance(not_after, str):
            try:
                expires_at = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                days_until_expiry = (expires_at - datetime.utcnow()).days
            except ValueError:
                days_until_expiry = None

        value = {
            "host": host,
            "port": port,
            "subject": certificate.get("subject"),
            "issuer": certificate.get("issuer"),
            "not_before": certificate.get("notBefore"),
            "not_after": not_after,
            "days_until_expiry": days_until_expiry,
            "subject_alt_name": certificate.get("subjectAltName"),
        }
        output = {
            "observations": [
                {
                    "type": "tls_certificate",
                    "value": value,
                    "confidence": 1.0,
                }
            ]
        }
        return ToolResult.ok(output=output, stdout=f"{host}:{port} cert expires {not_after}\n")


class HttpResponseData:
    def __init__(self, status_code: int, headers: Message, body: bytes) -> None:
        self.status_code = status_code
        self.headers = headers
        self.body = body


def normalize_url(raw_input: dict[str, Any]) -> str:
    raw_url = str(raw_input.get("url") or raw_input.get("target") or "").strip()
    if not raw_url:
        host = str(raw_input.get("host", "")).strip()
        if not host:
            raise ValueError("url, target, or host is required.")
        scheme = str(raw_input.get("scheme", "https")).strip() or "https"
        raw_url = f"{scheme}://{host}"
    if "://" not in raw_url:
        raw_url = f"https://{raw_url}"
    parsed = urlparse(raw_url)
    if parsed.scheme not in {"http", "https"}:
        raise ValueError(f"Unsupported URL scheme: {parsed.scheme}")
    if not parsed.hostname:
        raise ValueError(f"URL is missing host: {raw_url}")
    return raw_url


def fetch_url(url: str, timeout_seconds: int) -> HttpResponseData:
    request = Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urlopen(request, timeout=timeout_seconds) as response:
            assert isinstance(response, HTTPResponse)
            return HttpResponseData(
                response.status,
                response.headers,
                response.read(512 * 1024),
            )
    except HTTPError as exc:
        return HttpResponseData(exc.code, exc.headers, exc.read(512 * 1024))
    except TimeoutError:
        raise
    except URLError as exc:
        reason = exc.reason if hasattr(exc, "reason") else exc
        raise ConnectionError(str(reason)) from exc


def decode_body(body: bytes, headers: Message) -> str:
    charset = headers.get_content_charset() or "utf-8"
    return body.decode(charset, errors="replace")


def extract_title(body_text: str) -> str | None:
    match = TITLE_PATTERN.search(body_text)
    if not match:
        return None
    return re.sub(r"\s+", " ", match.group(1)).strip()


def looks_like_json_response(content_type: str | None, body_text: str) -> bool:
    if content_type and "json" in content_type.lower():
        return True
    stripped = body_text.lstrip()
    return stripped.startswith("{") or stripped.startswith("[")


def parse_robots(body_text: str) -> dict[str, Any]:
    disallow = []
    allow = []
    sitemap = []
    for raw_line in body_text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        key = key.strip().lower()
        value = value.strip()
        if key == "disallow" and value:
            disallow.append(value)
        elif key == "allow" and value:
            allow.append(value)
        elif key == "sitemap" and value:
            sitemap.append(value)
    return {"disallow": disallow[:200], "allow": allow[:200], "sitemap": sitemap[:50]}


def resolve_cname(host: str) -> str | None:
    try:
        canonical_name, _, _ = socket.gethostbyaddr(host)
    except (socket.herror, socket.gaierror, OSError):
        return None
    canonical_name = canonical_name.lower().rstrip(".")
    return canonical_name if canonical_name and canonical_name != host else None


def resolve_mx(host: str, timeout_seconds: int) -> list[dict[str, Any]]:
    if not shutil.which("nslookup"):
        return []
    try:
        completed = subprocess.run(
            ["nslookup", "-type=mx", host],
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return []
    if completed.returncode not in {0, 1}:
        return []
    return parse_nslookup_mx(completed.stdout)


def parse_nslookup_mx(output: str) -> list[dict[str, Any]]:
    records = []
    pattern = re.compile(
        r"mail exchanger\s*=\s*(?P<exchange>[^\s]+).*?MX preference\s*=\s*(?P<preference>\d+)",
        re.IGNORECASE,
    )
    reverse_pattern = re.compile(
        r"MX preference\s*=\s*(?P<preference>\d+).*?mail exchanger\s*=\s*(?P<exchange>[^\s]+)",
        re.IGNORECASE,
    )
    for line in output.splitlines():
        match = pattern.search(line) or reverse_pattern.search(line)
        if match:
            records.append(
                {
                    "exchange": match.group("exchange").rstrip("."),
                    "preference": int(match.group("preference")),
                }
            )
    return records


def fetch_certificate(host: str, port: int, timeout_seconds: int) -> dict[str, Any]:
    context = ssl.create_default_context()
    with socket.create_connection((host, port), timeout=timeout_seconds) as sock:
        with context.wrap_socket(sock, server_hostname=host) as tls_sock:
            certificate = tls_sock.getpeercert()
            return dict(certificate)
