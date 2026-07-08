from __future__ import annotations

import json
import os
import re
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
        executable = find_nmap(os.getenv("NMAP_PATH"))
        if not executable:
            return ToolResult.error(ToolErrorType.TOOL_MISSING, "nmap not found.")

        command = [
            executable,
            "-sV",
            "-Pn",
            *nmap_port_args(tool_input["ports"]),
            "-oX",
            "-",
            tool_input["target"],
        ]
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


class PortScanTool(BaseTool):
    spec = ToolSpec(
        name="port_scan",
        description="Use masscan for fast open-port discovery, then nmap for service/version enrichment.",
        risk_level=RiskLevel.ACTIVE,
        timeout_seconds=180,
        requires_approval=True,
        active_target_required=True,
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
        ports = normalize_nmap_ports(raw_input.get("ports", raw_input.get("port_profile", "web")))
        rate = max(1, min(int(raw_input.get("masscan_rate", 1000)), 10000))
        timeout_seconds = max(10, min(int(raw_input.get("timeout_seconds", self.spec.timeout_seconds)), 3600))
        return {
            "target": target.lower().rstrip("."),
            "ports": ports,
            "masscan_rate": rate,
            "timeout_seconds": timeout_seconds,
            "masscan_path": clean_string(raw_input.get("masscan_path")) or os.getenv("MASSCAN_PATH"),
            "nmap_path": clean_string(raw_input.get("nmap_path")) or os.getenv("NMAP_PATH"),
            "url": f"{scheme}://{target.lower().rstrip('.')}",
        }

    def run(self, tool_input: dict[str, Any], context: ToolCallContext) -> ToolResult:
        masscan = find_masscan(tool_input.get("masscan_path"))
        nmap = find_nmap(tool_input.get("nmap_path"))
        target = tool_input["target"]
        ports = tool_input["ports"]
        observations: list[dict[str, Any]] = []
        assets: list[dict[str, Any]] = []
        timeout_seconds = int(tool_input["timeout_seconds"])
        masscan_used = False
        nmap_enriched = False
        open_ports: list[int] = []
        stdout_parts: list[str] = []
        stderr_parts: list[str] = []

        if masscan:
            masscan_used = True
            command = build_masscan_command(masscan, target, ports, int(tool_input["masscan_rate"]))
            completed = run_command(command, timeout_seconds)
            stdout_parts.append(completed.stdout)
            stderr_parts.append(completed.stderr)
            if completed.returncode != 0:
                observations.append(
                    {
                        "type": "port_scan_warning",
                        "value": {"stage": "masscan", "message": f"masscan exited with code {completed.returncode}"},
                        "confidence": 0.8,
                    }
                )
            else:
                open_ports = parse_masscan_open_ports(completed.stdout, target)
                for port in open_ports:
                    observations.append(
                        {
                            "type": "masscan_open_port",
                            "value": {"target": target, "port": port, "protocol": "tcp"},
                            "confidence": 0.9,
                        }
                    )

        if not masscan or not open_ports:
            if not nmap:
                message = "masscan and nmap are both unavailable." if not masscan else "masscan found no open ports and nmap is unavailable."
                return ToolResult.error(
                    ToolErrorType.TOOL_MISSING,
                    message,
                    output={
                        "observations": [
                            *observations,
                            port_scan_summary(target, ports, open_ports, masscan_used, nmap_enriched),
                        ]
                    },
                    stdout="\n".join(stdout_parts),
                    stderr="\n".join(stderr_parts),
                )
            nmap_result = run_nmap_scan(nmap, target, ports, timeout_seconds)
            stdout_parts.append(nmap_result.stdout)
            stderr_parts.append(nmap_result.stderr)
            if nmap_result.returncode != 0:
                return ToolResult.error(
                    ToolErrorType.UNKNOWN,
                    f"nmap exited with code {nmap_result.returncode}",
                    output={"observations": [*observations, port_scan_summary(target, ports, open_ports, masscan_used, nmap_enriched)]},
                    stdout="\n".join(stdout_parts),
                    stderr="\n".join(stderr_parts),
                )
            parsed = parse_nmap_xml(nmap_result.stdout, target)
            assets.extend(parsed.get("assets", []))
            observations.extend(parsed.get("observations", []))
            open_ports = sorted({int(asset["port"]) for asset in assets if isinstance(asset.get("port"), int)})
            nmap_enriched = True
        elif nmap:
            enriched_ports = ",".join(str(port) for port in sorted(open_ports))
            nmap_result = run_nmap_scan(nmap, target, enriched_ports, timeout_seconds)
            stdout_parts.append(nmap_result.stdout)
            stderr_parts.append(nmap_result.stderr)
            if nmap_result.returncode == 0:
                parsed = parse_nmap_xml(nmap_result.stdout, target)
                assets.extend(parsed.get("assets", []))
                observations.extend(parsed.get("observations", []))
                nmap_enriched = True
            else:
                observations.append(
                    {
                        "type": "port_scan_warning",
                        "value": {"stage": "nmap", "message": f"nmap exited with code {nmap_result.returncode}"},
                        "confidence": 0.8,
                    }
                )

        assets = merge_port_assets(target, assets, open_ports, masscan_used, nmap_enriched)
        observations.append(port_scan_summary(target, ports, open_ports, masscan_used, nmap_enriched))
        return ToolResult.ok(
            output={"assets": assets, "observations": observations},
            stdout="\n".join(part for part in stdout_parts if part),
            stderr="\n".join(part for part in stderr_parts if part),
        )


def find_executable(name: str) -> str | None:
    return shutil.which(name)


def find_nmap(configured: str | None = None) -> str | None:
    if configured and Path(configured).is_file():
        return str(Path(configured))
    return find_executable("nmap")


def find_masscan(configured: str | None = None) -> str | None:
    candidates = []
    if configured:
        candidates.append(Path(configured))
    env_path = os.getenv("MASSCAN_PATH")
    if env_path:
        candidates.append(Path(env_path))
    candidates.extend(
        [
            Path("D:/ctf/tools/信息收集/masscan-master/bin/masscan.exe"),
            Path("D:/ctf/tools/信息收集/masscan-master/bin/masscan"),
            Path("D:/ctf/tools/web/masscan/masscan.exe"),
            Path("D:/ctf/tools/pentest testing/masscan/masscan.exe"),
        ]
    )
    for candidate in candidates:
        if candidate.is_file():
            return str(candidate)
    return find_executable("masscan")


def build_masscan_command(executable: str, target: str, ports: str, rate: int) -> list[str]:
    return [
        executable,
        target,
        *masscan_port_args(ports),
        "--rate",
        str(rate),
        "--wait",
        "0",
        "--open-only",
        "--output-format",
        "list",
        "--output-filename",
        "-",
    ]


def masscan_port_args(ports: str) -> list[str]:
    if ports.startswith("top-"):
        return ["--top-ports", ports.removeprefix("top-")]
    return ["-p", ports]


def run_nmap_scan(executable: str, target: str, ports: str, timeout_seconds: int) -> subprocess.CompletedProcess[str]:
    command = [
        executable,
        "-sV",
        "-Pn",
        *nmap_port_args(ports),
        "-oX",
        "-",
        target,
    ]
    return run_command(command, timeout_seconds)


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


def parse_masscan_open_ports(output: str, target: str) -> list[int]:
    ports = set()
    for line in output.splitlines():
        cleaned = line.strip()
        if not cleaned or cleaned.startswith("#"):
            continue
        json_port = parse_masscan_json_line(cleaned, target)
        if json_port is not None:
            ports.add(json_port)
            continue
        for pattern in (
            r"open\s+tcp\s+(\d+)",
            r"Discovered\s+open\s+port\s+(\d+)/tcp",
            r"Host:\s+\S+\s+\(\S+\)\s+Ports:\s+(\d+)/open/tcp",
        ):
            match = re.search(pattern, cleaned, re.I)
            if match:
                ports.add(int(match.group(1)))
                break
    return sorted(ports)


def parse_masscan_json_line(line: str, target: str) -> int | None:
    if not line.startswith("{"):
        return None
    try:
        item = json.loads(line)
    except json.JSONDecodeError:
        return None
    ip = str(item.get("ip") or item.get("host") or "")
    if ip and ip not in {target, ""}:
        pass
    ports = item.get("ports")
    if isinstance(ports, list) and ports:
        port = ports[0].get("port") if isinstance(ports[0], dict) else None
        if isinstance(port, int):
            return port
    port = item.get("port")
    return int(port) if isinstance(port, int) else None


def merge_port_assets(
    target: str,
    nmap_assets: list[dict[str, Any]],
    open_ports: list[int],
    masscan_used: bool,
    nmap_enriched: bool,
) -> list[dict[str, Any]]:
    by_port = {
        int(asset["port"]): dict(asset)
        for asset in nmap_assets
        if isinstance(asset.get("port"), int)
    }
    assets = []
    for port in sorted(set(open_ports) | set(by_port)):
        asset = by_port.get(
            port,
            {
                "host": target,
                "ip": None,
                "port": port,
                "service": "unknown",
                "tech": {},
            },
        )
        tech = asset.get("tech") if isinstance(asset.get("tech"), dict) else {}
        asset["tech"] = {
            **tech,
            "discovered_by": "masscan" if masscan_used else "nmap",
            "enriched_by": "nmap" if nmap_enriched and port in by_port else None,
        }
        assets.append(asset)
    return assets


def port_scan_summary(
    target: str,
    ports: str,
    open_ports: list[int],
    masscan_used: bool,
    nmap_enriched: bool,
) -> dict[str, Any]:
    return {
        "type": "port_scan_result",
        "value": {
            "target": target,
            "requested_ports": ports,
            "open_ports": sorted(open_ports),
            "masscan_used": masscan_used,
            "nmap_enriched": nmap_enriched,
        },
        "confidence": 0.95 if open_ports else 0.75,
    }


def clean_string(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text or None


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
