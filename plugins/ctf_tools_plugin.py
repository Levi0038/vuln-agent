from __future__ import annotations

import os
import json
import sys
import subprocess
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from vuln_agent.analysis.nuclei_parser import parse_nuclei_jsonl
from vuln_agent.safety import RiskLevel
from vuln_agent.tools.base import BaseTool, ToolCallContext, ToolErrorType, ToolResult, ToolSpec, ToolStatus
from vuln_agent.tools.crawl import parse_katana_jsonl
from vuln_agent.tools.external import parse_httpx_jsonl


TOOLS_ROOT = Path(os.getenv("VULN_AGENT_CTF_TOOLS_ROOT", "D:/ctf/tools"))
WEB_ROOT = TOOLS_ROOT / "web"
PENTEST_ROOT = TOOLS_ROOT / "pentest testing"
PROJECTDISCOVERY_ROOT = WEB_ROOT / "projectdiscovery"


class CtfToolsInventoryTool(BaseTool):
    spec = ToolSpec(
        name="ctf_tools_inventory",
        description="Inventory important local tools under D:/ctf/tools without running scanners.",
        risk_level=RiskLevel.PASSIVE,
        timeout_seconds=10,
    )

    def run(self, tool_input: dict[str, Any], context: ToolCallContext) -> ToolResult:
        tools = discover_tools()
        return ToolResult.ok(
            output={
                "observations": [
                    {
                        "type": "ctf_tools_inventory",
                        "value": {"root": str(TOOLS_ROOT), "tools": tools},
                        "confidence": 1.0,
                    }
                ]
            },
            stdout="\n".join(f"{item['name']} {item['path']}" for item in tools),
        )


class CtfNucleiTool(BaseTool):
    spec = ToolSpec(
        name="ctf_nuclei",
        description="Run nuclei.exe from D:/ctf/tools/pentest testing with safe rate limits and JSONL parsing.",
        risk_level=RiskLevel.ACTIVE,
        timeout_seconds=120,
        requires_approval=True,
        active_target_required=True,
    )

    def validate_input(self, raw_input: dict[str, Any]) -> dict[str, Any]:
        url = str(raw_input.get("url") or "").strip()
        if not url:
            raise ValueError("url is required.")
        return {
            "url": url,
            "severity": [str(item) for item in raw_input.get("severity", ["low", "medium", "high", "critical"])],
            "rate_limit": int(raw_input.get("rate_limit", 2)),
            "templates": [str(item) for item in raw_input.get("templates", [])],
            "interactive_mode": bool(raw_input.get("interactive_mode", False)),
        }

    def run(self, tool_input: dict[str, Any], context: ToolCallContext) -> ToolResult:
        if tool_input["interactive_mode"] and not tool_input["templates"]:
            return ToolResult(
                status=ToolStatus.SKIPPED,
                error_type=ToolErrorType.PERMISSION_DENIED,
                message="ctf_nuclei deferred: interactive mode requires explicit nuclei templates to avoid slow broad scans.",
                output={
                    "observations": [
                        {
                            "type": "ctf_nuclei_deferred",
                            "value": {
                                "reason": "interactive_without_templates",
                                "url": tool_input["url"],
                                "suggestion": "选择少量精确模板，或改用 llm_payload_probe/safe_scan 做定向验证。",
                            },
                            "confidence": 1.0,
                        }
                    ]
                },
            )
        nuclei = find_local_nuclei()
        if nuclei is None:
            return ToolResult.error(ToolErrorType.TOOL_MISSING, "D:/ctf/tools nuclei.exe not found.")
        command = [
            str(nuclei),
            "-u",
            tool_input["url"],
            "-jsonl",
            "-silent",
            "-rl",
            str(tool_input["rate_limit"]),
        ]
        if tool_input["severity"]:
            command.extend(["-severity", ",".join(tool_input["severity"])])
        for template in tool_input["templates"][:40]:
            command.extend(["-t", template])
        try:
            completed = subprocess.run(
                command,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=self.spec.timeout_seconds,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            stdout = exc.stdout if isinstance(exc.stdout, str) else ""
            stderr = exc.stderr if isinstance(exc.stderr, str) else str(exc)
            return ToolResult.error(
                ToolErrorType.TIMEOUT,
                f"ctf_nuclei timed out after {self.spec.timeout_seconds}s; use fewer explicit templates or a narrower target.",
                stdout=stdout,
                stderr=stderr,
                output={
                    "observations": [
                        {
                            "type": "ctf_nuclei_timeout",
                            "value": {
                                "url": tool_input["url"],
                                "templates": tool_input["templates"][:40],
                                "command": redact_command(command),
                                "timeout_seconds": self.spec.timeout_seconds,
                            },
                            "confidence": 1.0,
                        }
                    ]
                },
            )
        if completed.returncode not in {0, 1}:
            return ToolResult.error(
                ToolErrorType.UNKNOWN,
                f"ctf_nuclei exited with code {completed.returncode}",
                stdout=completed.stdout,
                stderr=completed.stderr,
            )
        parsed = parse_nuclei_jsonl(completed.stdout)
        return ToolResult.ok(
            output={
                **parsed,
                "observations": [
                    *parsed.get("observations", []),
                    {
                        "type": "ctf_nuclei_summary",
                        "value": {"executable": str(nuclei), "command": redact_command(command)},
                        "confidence": 1.0,
                    },
                ],
            },
            stdout=completed.stdout,
            stderr=completed.stderr,
        )


class CtfHttpxTool(BaseTool):
    spec = ToolSpec(
        name="ctf_httpx",
        description="Run httpx.exe from D:/ctf/tools/web/projectdiscovery for HTTP probing.",
        risk_level=RiskLevel.PASSIVE,
        timeout_seconds=60,
        target_scope_required=True,
    )

    def validate_input(self, raw_input: dict[str, Any]) -> dict[str, Any]:
        url = str(raw_input.get("url") or raw_input.get("target") or "").strip()
        if not url:
            raise ValueError("url is required.")
        return {"url": url}

    def run(self, tool_input: dict[str, Any], context: ToolCallContext) -> ToolResult:
        executable = find_first_existing(
            PROJECTDISCOVERY_ROOT / "httpx" / "pd-httpx.exe",
            PROJECTDISCOVERY_ROOT / "httpx" / "httpx.exe",
        )
        if executable is None:
            return ToolResult.error(ToolErrorType.TOOL_MISSING, "web/projectdiscovery httpx not found.")
        command = [
            str(executable),
            "-json",
            "-status-code",
            "-title",
            "-tech-detect",
            "-web-server",
            "-u",
            tool_input["url"],
        ]
        completed = run_local_command(command, self.spec.timeout_seconds)
        if completed.returncode != 0:
            return ToolResult.error(
                ToolErrorType.UNKNOWN,
                f"ctf_httpx exited with code {completed.returncode}",
                stdout=completed.stdout,
                stderr=completed.stderr,
            )
        try:
            parsed = parse_httpx_jsonl(completed.stdout)
        except Exception as exc:
            return ToolResult.error(ToolErrorType.PARSER_ERROR, str(exc), stdout=completed.stdout, stderr=completed.stderr)
        parsed.setdefault("observations", []).append(
            {"type": "ctf_httpx_summary", "value": {"executable": str(executable)}, "confidence": 1.0}
        )
        return ToolResult.ok(output=parsed, stdout=completed.stdout, stderr=completed.stderr)


class CtfKatanaTool(BaseTool):
    spec = ToolSpec(
        name="ctf_katana",
        description="Run katana.exe from D:/ctf/tools/web/projectdiscovery for scoped crawling.",
        risk_level=RiskLevel.PASSIVE,
        timeout_seconds=120,
        target_scope_required=True,
    )

    def validate_input(self, raw_input: dict[str, Any]) -> dict[str, Any]:
        url = str(raw_input.get("url") or "").strip()
        if not url:
            raise ValueError("url is required.")
        depth = max(1, min(int(raw_input.get("depth", 2)), 5))
        return {"url": url, "depth": depth}

    def run(self, tool_input: dict[str, Any], context: ToolCallContext) -> ToolResult:
        executable = find_first_existing(PROJECTDISCOVERY_ROOT / "katana" / "katana.exe")
        if executable is None:
            return ToolResult.error(ToolErrorType.TOOL_MISSING, "web/projectdiscovery katana not found.")
        command = [
            str(executable),
            "-u",
            tool_input["url"],
            "-jsonl",
            "-d",
            str(tool_input["depth"]),
            "-silent",
            "-jc",
            "-kf",
            "robotstxt,sitemapxml",
        ]
        completed = run_local_command(command, self.spec.timeout_seconds)
        if completed.returncode != 0:
            return ToolResult.error(
                ToolErrorType.UNKNOWN,
                f"ctf_katana exited with code {completed.returncode}",
                stdout=completed.stdout,
                stderr=completed.stderr,
            )
        parsed = parse_katana_jsonl(completed.stdout)
        parsed.setdefault("observations", []).append(
            {"type": "ctf_katana_summary", "value": {"executable": str(executable)}, "confidence": 1.0}
        )
        return ToolResult.ok(output=parsed, stdout=completed.stdout, stderr=completed.stderr)


class CtfDirsearchTool(BaseTool):
    spec = ToolSpec(
        name="ctf_dirsearch",
        description="Run dirsearch from D:/ctf/tools/web with conservative settings and parse JSON report.",
        risk_level=RiskLevel.ACTIVE,
        timeout_seconds=180,
        requires_approval=True,
        active_target_required=True,
    )

    def validate_input(self, raw_input: dict[str, Any]) -> dict[str, Any]:
        url = str(raw_input.get("url") or "").strip()
        if not url:
            raise ValueError("url is required.")
        return {
            "url": url,
            "threads": max(1, min(int(raw_input.get("threads", 5)), 10)),
            "extensions": str(raw_input.get("extensions", "php,html,js,txt,json")),
        }

    def run(self, tool_input: dict[str, Any], context: ToolCallContext) -> ToolResult:
        script = WEB_ROOT / "dirsearch-master" / "dirsearch.py"
        if not script.is_file():
            return ToolResult.error(ToolErrorType.TOOL_MISSING, "web/dirsearch-master/dirsearch.py not found.")
        report_path = Path(context.run_dir) / "artifacts" / "ctf_dirsearch" / f"{safe_name(tool_input['url'])}.json"
        report_path.parent.mkdir(parents=True, exist_ok=True)
        command = [
            sys.executable,
            str(script),
            "-u",
            tool_input["url"],
            "-e",
            tool_input["extensions"],
            "-t",
            str(tool_input["threads"]),
            "--output-formats",
            "json",
            "--output-file",
            str(report_path),
            "--no-color",
            "--full-url",
            "--include-status",
            "200,204,301,302,307,308,401,403",
        ]
        completed = run_local_command(command, self.spec.timeout_seconds, cwd=script.parent)
        if completed.returncode not in {0, 1}:
            return ToolResult.error(
                ToolErrorType.UNKNOWN,
                f"ctf_dirsearch exited with code {completed.returncode}",
                stdout=completed.stdout,
                stderr=completed.stderr,
            )
        parsed = parse_dirsearch_report(report_path, tool_input["url"])
        parsed.setdefault("observations", []).append(
            {
                "type": "ctf_dirsearch_summary",
                "value": {"report_path": str(report_path), "command": redact_command(command)},
                "confidence": 1.0,
            }
        )
        return ToolResult.ok(output=parsed, stdout=completed.stdout, stderr=completed.stderr)


class CtfFscanTool(BaseTool):
    spec = ToolSpec(
        name="ctf_fscan",
        description="Run fscan from D:/ctf/tools/pentest testing for controlled host/service discovery.",
        risk_level=RiskLevel.ACTIVE,
        timeout_seconds=120,
        requires_approval=True,
        active_target_required=True,
    )

    def validate_input(self, raw_input: dict[str, Any]) -> dict[str, Any]:
        target = str(raw_input.get("target") or raw_input.get("host") or "").strip()
        if not target:
            url = str(raw_input.get("url") or "")
            target = urlparse(url).hostname or ""
        if not target:
            raise ValueError("target, host, or url is required.")
        ports = str(raw_input.get("ports", "80,443")).strip() or "80,443"
        return {"target": target, "ports": ports, "url": f"http://{target}"}

    def run(self, tool_input: dict[str, Any], context: ToolCallContext) -> ToolResult:
        executable = find_first_existing(PENTEST_ROOT / "fscan" / "fscan.exe", PENTEST_ROOT / "fscan" / "fscan")
        if executable is None:
            return ToolResult.error(ToolErrorType.TOOL_MISSING, "pentest testing/fscan not found.")
        command = [
            str(executable),
            "-h",
            tool_input["target"],
            "-p",
            tool_input["ports"],
            "-nobr",
        ]
        completed = run_local_command(command, self.spec.timeout_seconds)
        if completed.returncode != 0:
            return ToolResult.error(
                ToolErrorType.UNKNOWN,
                f"ctf_fscan exited with code {completed.returncode}",
                stdout=completed.stdout,
                stderr=completed.stderr,
            )
        return ToolResult.ok(output=parse_fscan_output(completed.stdout, tool_input["target"]), stdout=completed.stdout, stderr=completed.stderr)


def discover_tools() -> list[dict[str, str]]:
    candidates = [
        ("nuclei", PENTEST_ROOT / "nuclei.exe"),
        ("pd_httpx", PROJECTDISCOVERY_ROOT / "httpx" / "pd-httpx.exe"),
        ("httpx", PROJECTDISCOVERY_ROOT / "httpx" / "httpx.exe"),
        ("katana", PROJECTDISCOVERY_ROOT / "katana" / "katana.exe"),
        ("dirsearch", WEB_ROOT / "dirsearch-master" / "dirsearch.py"),
        ("fscan", PENTEST_ROOT / "fscan" / "fscan.exe"),
        ("awvs_cli", PENTEST_ROOT / "awvs" / "wvsc.exe"),
        ("busybox", PENTEST_ROOT / "busybox-1.38.0" / "busybox.exe"),
        ("burpsuite", WEB_ROOT / "BurpSuite v2.1" / "BurpSuite v2.1" / "burpsuite_pro_v2.1.jar"),
        ("githack", WEB_ROOT / "GitHack-master" / "GitHack.py"),
        ("svn_extractor", WEB_ROOT / "svn-extractor-master" / "svn_extractor.py"),
        ("jwt_tool", WEB_ROOT / "jwt_tool-master" / "jwt_tool.py"),
        ("shiro_attack", WEB_ROOT / "shiroattack2" / "shiro_attack-4.7.1-SNAPSHOT.jar"),
    ]
    tools = []
    for name, path in candidates:
        if path.exists():
            tools.append({"name": name, "path": str(path), "category": category_for(name)})
    return tools


def category_for(name: str) -> str:
    if name in {"nuclei", "pd_httpx", "httpx", "katana", "dirsearch", "fscan"}:
        return "agent_integrated"
    if name in {"githack", "svn_extractor", "jwt_tool"}:
        return "manual_or_future_plugin"
    if name in {"shiro_attack", "burpsuite", "awvs_cli"}:
        return "manual_review_required"
    if name == "nuclei":
        return "template_scanner"
    if name == "awvs_cli":
        return "commercial_scanner_manual_review"
    return "utility"


def find_local_nuclei() -> Path | None:
    path = PENTEST_ROOT / "nuclei.exe"
    return path if path.exists() else None


def find_first_existing(*paths: Path) -> Path | None:
    for path in paths:
        if path.is_file():
            return path
    return None


def run_local_command(
    command: list[str],
    timeout_seconds: int,
    cwd: Path | None = None,
) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(
            command,
            cwd=str(cwd) if cwd else None,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_seconds,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise TimeoutError(str(exc)) from exc


def parse_dirsearch_report(report_path: Path, base_url: str) -> dict[str, Any]:
    if not report_path.is_file():
        return {"endpoints": [], "observations": []}
    loaded = json.loads(report_path.read_text(encoding="utf-8"))
    results = loaded.get("results", []) if isinstance(loaded, dict) else []
    endpoints = []
    observations = []
    findings = []
    for item in results:
        if not isinstance(item, dict):
            continue
        url = str(item.get("url") or "")
        if not url:
            continue
        status = item.get("status")
        endpoints.append({"method": "GET", "url": url, "status_code": status})
        observations.append({"type": "ctf_dirsearch_result", "value": item, "confidence": 0.9})
        if status in {200, 401, 403} and interesting_dirsearch_url(url):
            findings.append(
                {
                    "title": "Potential sensitive path discovered by dirsearch",
                    "severity": "medium" if status == 200 else "low",
                    "confidence": "probable",
                    "status": "probable",
                    "url": url,
                    "evidence": {"check": "ctf_dirsearch", "status_code": status, "base_url": base_url},
                }
            )
    return {"endpoints": endpoints, "observations": observations, "findings": findings}


def interesting_dirsearch_url(url: str) -> bool:
    lowered = url.lower()
    return any(token in lowered for token in ("admin", "backup", ".git", ".env", "swagger", "config", "debug", "upload"))


def parse_fscan_output(output: str, target: str) -> dict[str, Any]:
    assets = []
    observations = []
    for line in output.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        observations.append({"type": "ctf_fscan_line", "value": {"line": stripped}, "confidence": 0.7})
        if "open" in stripped.lower():
            assets.append({"host": target, "service": "unknown", "tech": {"raw": stripped}})
    return {"assets": assets, "observations": observations}


def safe_name(value: str) -> str:
    return "".join(ch if ch.isalnum() else "_" for ch in value)[:80]


def redact_command(command: list[str]) -> list[str]:
    return ["<redacted>" if "token" in item.lower() or "key" in item.lower() else item for item in command]


def register_tools(registry: Any) -> None:
    registry.register(CtfToolsInventoryTool())
    registry.register(CtfNucleiTool())
    registry.register(CtfHttpxTool())
    registry.register(CtfKatanaTool())
    registry.register(CtfDirsearchTool())
    registry.register(CtfFscanTool())
