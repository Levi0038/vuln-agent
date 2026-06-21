from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from vuln_agent.analysis.nuclei_parser import parse_nuclei_jsonl
from vuln_agent.safety import RiskLevel, classify_discovered_url
from vuln_agent.safety.scope import AssetScopeStatus
from vuln_agent.tools.base import BaseTool, ToolCallContext, ToolErrorType, ToolResult, ToolSpec
from vuln_agent.tools.external import find_executable, run_command
from vuln_agent.tools.recon import normalize_url


class NucleiTool(BaseTool):
    spec = ToolSpec(
        name="nuclei",
        description="Run ProjectDiscovery nuclei with selected templates/tags and parse JSONL findings.",
        risk_level=RiskLevel.ACTIVE,
        timeout_seconds=300,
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
            "templates": normalize_list(raw_input.get("templates")),
            "tags": normalize_list(raw_input.get("tags")) or ["exposure", "misconfig", "cve"],
            "exclude_tags": normalize_list(raw_input.get("exclude_tags")),
            "severity": normalize_list(raw_input.get("severity"))
            or ["low", "medium", "high", "critical"],
            "rate_limit": int(raw_input.get("rate_limit", 2)),
            "max_targets": int(raw_input.get("max_targets", 100)),
        }

    def run(self, tool_input: dict[str, Any], context: ToolCallContext) -> ToolResult:
        executable = find_nuclei()
        if not executable:
            return ToolResult.error(ToolErrorType.TOOL_MISSING, "ProjectDiscovery nuclei not found.")

        targets = select_targets(tool_input, context)
        if not targets:
            return ToolResult.error(ToolErrorType.OUT_OF_SCOPE, "No in-scope nuclei targets.")

        command = build_nuclei_command(executable, tool_input, targets, context)
        completed = run_command(command, self.spec.timeout_seconds)
        if completed.returncode != 0:
            return ToolResult.error(
                ToolErrorType.UNKNOWN,
                f"nuclei exited with code {completed.returncode}",
                stdout=completed.stdout,
                stderr=completed.stderr,
            )
        parsed = parse_nuclei_jsonl(completed.stdout)
        parsed.setdefault("observations", []).append(
            {
                "type": "nuclei_summary",
                "value": {
                    "targets": len(targets),
                    "templates": tool_input["templates"],
                    "tags": tool_input["tags"],
                    "exclude_tags": tool_input["exclude_tags"],
                    "severity": tool_input["severity"],
                    "findings": len(parsed.get("findings", [])),
                },
                "confidence": 1.0,
            }
        )
        return ToolResult.ok(output=parsed, stdout=completed.stdout, stderr=completed.stderr)


def normalize_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [item.strip() for item in value.split(",") if item.strip()]
    if isinstance(value, list):
        return [str(item).strip() for item in value if str(item).strip()]
    return []


def select_targets(tool_input: dict[str, Any], context: ToolCallContext) -> list[str]:
    urls = [tool_input["url"], *tool_input["endpoint_urls"]]
    selected = []
    seen = set()
    for url in urls:
        if url in seen:
            continue
        if classify_discovered_url(url, context.scope) != AssetScopeStatus.IN_SCOPE:
            continue
        seen.add(url)
        selected.append(url)
        if len(selected) >= int(tool_input["max_targets"]):
            break
    return selected


def build_nuclei_command(
    executable: str,
    tool_input: dict[str, Any],
    targets: list[str],
    context: ToolCallContext,
) -> list[str]:
    command = [
        executable,
        "-jsonl",
        "-silent",
        "-no-color",
        "-disable-update-check",
        "-rl",
        str(tool_input["rate_limit"]),
        "-severity",
        ",".join(tool_input["severity"]),
    ]
    for template in tool_input["templates"]:
        command.extend(["-t", template])
    if tool_input["tags"]:
        command.extend(["-tags", ",".join(tool_input["tags"])])
    if tool_input["exclude_tags"]:
        command.extend(["-exclude-tags", ",".join(tool_input["exclude_tags"])])
    if len(targets) == 1:
        command.extend(["-u", targets[0]])
    else:
        target_file = write_target_file(targets, context)
        command.extend(["-l", str(target_file)])
    return command


def write_target_file(targets: list[str], context: ToolCallContext) -> Path:
    artifact_dir = Path(context.run_dir) / "artifacts" / "nuclei"
    artifact_dir.mkdir(parents=True, exist_ok=True)
    target_file = artifact_dir / "targets.txt"
    target_file.write_text("\n".join(targets) + "\n", encoding="utf-8")
    return target_file


def find_nuclei() -> str | None:
    configured = os.getenv("NUCLEI_PATH")
    if configured and Path(configured).is_file():
        return configured
    preferred = Path("D:/ctf/tools/pentest testing/nuclei.exe")
    if preferred.is_file():
        return str(preferred)
    return find_executable("nuclei")
