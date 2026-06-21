from __future__ import annotations

import json
import os
import shutil
import subprocess
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from vuln_agent.safety import RiskLevel
from vuln_agent.tools.base import BaseTool, ToolCallContext, ToolErrorType, ToolResult, ToolSpec
from vuln_agent.tools.recon import normalize_url


class ProjectDiscoveryHttpxTool(BaseTool):
    spec = ToolSpec(
        name="pd_httpx",
        description="Run ProjectDiscovery httpx and parse JSON output.",
        risk_level=RiskLevel.PASSIVE,
        timeout_seconds=60,
        target_scope_required=True,
    )

    def validate_input(self, raw_input: dict[str, Any]) -> dict[str, Any]:
        url = normalize_url(raw_input)
        return {"url": url}

    def run(self, tool_input: dict[str, Any], context: ToolCallContext) -> ToolResult:
        executable = find_pd_httpx()
        if not executable:
            return ToolResult.error(ToolErrorType.TOOL_MISSING, "ProjectDiscovery httpx not found.")

        command = [
            executable,
            "-json",
            "-status-code",
            "-title",
            "-tech-detect",
            "-web-server",
            "-u",
            tool_input["url"],
        ]
        completed = run_command(command, self.spec.timeout_seconds)
        if completed.returncode != 0:
            return ToolResult.error(
                ToolErrorType.UNKNOWN,
                f"httpx exited with code {completed.returncode}",
                stdout=completed.stdout,
                stderr=completed.stderr,
            )
        try:
            parsed = parse_httpx_jsonl(completed.stdout)
        except (json.JSONDecodeError, TypeError, ValueError) as exc:
            return ToolResult.error(
                ToolErrorType.PARSER_ERROR,
                str(exc),
                stdout=completed.stdout,
                stderr=completed.stderr,
            )
        return ToolResult.ok(output=parsed, stdout=completed.stdout, stderr=completed.stderr)


class NmapTool(BaseTool):
    spec = ToolSpec(
        name="nmap",
        description="Run nmap port/service detection and parse XML output.",
        risk_level=RiskLevel.PASSIVE,
        timeout_seconds=120,
        target_scope_required=True,
    )

    def validate_input(self, raw_input: dict[str, Any]) -> dict[str, Any]:
        target = str(raw_input.get("target") or raw_input.get("host") or "").strip()
        scheme = str(raw_input.get("scheme", "https")).strip() or "https"
        if not target:
            url = raw_input.get("url")
            parsed = urlparse(str(url)) if url else None
            target = parsed.hostname if parsed else ""
            if parsed and parsed.scheme:
                scheme = parsed.scheme
        if not target:
            raise ValueError("target, host, or url is required.")
        ports = normalize_nmap_ports(raw_input.get("ports", "80,443"))
        normalized_target = target.lower().rstrip(".")
        return {"target": normalized_target, "ports": ports, "url": f"{scheme}://{normalized_target}"}

    def run(self, tool_input: dict[str, Any], context: ToolCallContext) -> ToolResult:
        executable = find_executable("nmap")
        if not executable:
            return ToolResult.error(ToolErrorType.TOOL_MISSING, "nmap not found.")

        command = [
            executable,
            "-sV",
            "-Pn",
            "-oX",
            "-",
            tool_input["target"],
        ]
        command[3:3] = nmap_port_args(tool_input["ports"])
        completed = run_command(command, self.spec.timeout_seconds)
        if completed.returncode != 0:
            return ToolResult.error(
                ToolErrorType.UNKNOWN,
                f"nmap exited with code {completed.returncode}",
                stdout=completed.stdout,
                stderr=completed.stderr,
            )
        try:
            parsed = parse_nmap_xml(completed.stdout, tool_input["target"])
        except ET.ParseError as exc:
            return ToolResult.error(
                ToolErrorType.PARSER_ERROR,
                str(exc),
                stdout=completed.stdout,
                stderr=completed.stderr,
            )
        return ToolResult.ok(output=parsed, stdout=completed.stdout, stderr=completed.stderr)


def find_executable(name: str) -> str | None:
    return shutil.which(name)


def normalize_nmap_ports(value: Any) -> str:
    raw = str(value or "").strip().lower()
    if not raw:
        return "80,443"
    normalized = raw.replace("_", "-").replace(" ", "")
    aliases = {
        "top1000": "top-1000",
        "top-1000": "top-1000",
        "topports1000": "top-1000",
        "default": "80,443",
        "web": "80,443,8080,8443",
        "common": "top-1000",
    }
    return aliases.get(normalized, normalized)


def nmap_port_args(ports: str) -> list[str]:
    if ports.startswith("top-"):
        count = ports.removeprefix("top-")
        if count.isdigit():
            return ["--top-ports", count]
    return ["-p", ports]


def find_pd_httpx() -> str | None:
    configured = os.getenv("PD_HTTPX_PATH")
    if configured and Path(configured).is_file():
        return configured
    bundled = Path("D:/ctf/tools/web/projectdiscovery/httpx/pd-httpx.exe")
    if bundled.is_file():
        return str(bundled)
    return find_executable("pd-httpx") or find_executable("httpx")


def run_command(command: list[str], timeout_seconds: int) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(
            command,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_seconds,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise TimeoutError(str(exc)) from exc


def parse_httpx_jsonl(output: str) -> dict[str, Any]:
    assets = []
    endpoints = []
    observations = []
    for line in output.splitlines():
        if not line.strip():
            continue
        item = json.loads(line)
        url = item.get("url") or item.get("input")
        if not url:
            continue
        parsed_url = urlparse(str(url))
        host = parsed_url.hostname or str(item.get("host", ""))
        status_code = item.get("status_code")
        if isinstance(status_code, str) and status_code.isdigit():
            status_code = int(status_code)
        title = item.get("title")
        server = item.get("webserver") or item.get("server")
        tech = item.get("tech") or item.get("technologies") or []
        assets.append(
            {
                "host": host,
                "scheme": parsed_url.scheme or None,
                "port": parsed_url.port,
                "service": "http",
                "title": title,
                "tech": {"server": server, "technologies": tech},
                "url": url,
            }
        )
        endpoints.append({"method": "GET", "url": url, "status_code": status_code})
        observations.append(
            {
                "type": "pd_httpx",
                "value": item,
                "confidence": 1.0,
            }
        )
    return {"assets": assets, "endpoints": endpoints, "observations": observations}


def parse_nmap_xml(output: str, target: str) -> dict[str, Any]:
    root = ET.fromstring(output)
    assets = []
    observations = []
    for host_node in root.findall("host"):
        address = host_node.find("address")
        ip = address.attrib.get("addr") if address is not None else None
        for port_node in host_node.findall("./ports/port"):
            state = port_node.find("state")
            if state is None or state.attrib.get("state") != "open":
                continue
            service = port_node.find("service")
            port = int(port_node.attrib["portid"])
            service_name = service.attrib.get("name") if service is not None else None
            product = service.attrib.get("product") if service is not None else None
            version = service.attrib.get("version") if service is not None else None
            assets.append(
                {
                    "host": target,
                    "ip": ip,
                    "port": port,
                    "service": service_name,
                    "tech": {"product": product, "version": version},
                }
            )
            observations.append(
                {
                    "type": "nmap_port",
                    "value": {
                        "target": target,
                        "ip": ip,
                        "port": port,
                        "service": service_name,
                        "product": product,
                        "version": version,
                    },
                    "confidence": 1.0,
                }
            )
    return {"assets": assets, "observations": observations}
