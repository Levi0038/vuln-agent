from __future__ import annotations

import os
import subprocess
from pathlib import Path
from typing import Any

from vuln_agent.analysis.nuclei_parser import parse_nuclei_jsonl
from vuln_agent.safety import RiskLevel
from vuln_agent.tools.base import BaseTool, ToolCallContext, ToolErrorType, ToolResult, ToolSpec


TOOLS_ROOT = Path(os.getenv("VULN_AGENT_CTF_TOOLS_ROOT", "D:/ctf/tools"))
PENTEST_ROOT = TOOLS_ROOT / "pentest testing"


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
        }

    def run(self, tool_input: dict[str, Any], context: ToolCallContext) -> ToolResult:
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
        completed = subprocess.run(
            command,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=self.spec.timeout_seconds,
            check=False,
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


def discover_tools() -> list[dict[str, str]]:
    candidates = [
        ("nuclei", PENTEST_ROOT / "nuclei.exe"),
        ("awvs_cli", PENTEST_ROOT / "awvs" / "wvsc.exe"),
        ("busybox", PENTEST_ROOT / "busybox-1.38.0" / "busybox.exe"),
    ]
    tools = []
    for name, path in candidates:
        if path.exists():
            tools.append({"name": name, "path": str(path), "category": category_for(name)})
    return tools


def category_for(name: str) -> str:
    if name == "nuclei":
        return "template_scanner"
    if name == "awvs_cli":
        return "commercial_scanner_manual_review"
    return "utility"


def find_local_nuclei() -> Path | None:
    path = PENTEST_ROOT / "nuclei.exe"
    return path if path.exists() else None


def redact_command(command: list[str]) -> list[str]:
    return ["<redacted>" if "token" in item.lower() or "key" in item.lower() else item for item in command]


def register_tools(registry: Any) -> None:
    registry.register(CtfToolsInventoryTool())
    registry.register(CtfNucleiTool())
