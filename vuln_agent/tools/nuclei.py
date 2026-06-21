from __future__ import annotations

import os
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlparse, urlunparse

from vuln_agent.analysis.nuclei_parser import parse_nuclei_jsonl
from vuln_agent.safety import RiskLevel, classify_discovered_url
from vuln_agent.safety.scope import AssetScopeStatus
from vuln_agent.tools.base import BaseTool, ToolCallContext, ToolErrorType, ToolResult, ToolSpec
from vuln_agent.tools.external import find_executable, run_command
from vuln_agent.tools.recon import normalize_url

SEVERITY_VALUES = {"info", "low", "medium", "high", "critical", "unknown"}
DEFAULT_NUCLEI_TAGS = ["exposure", "misconfig", "cve"]
STATIC_EXTENSIONS = {
    ".css",
    ".eot",
    ".gif",
    ".ico",
    ".jpeg",
    ".jpg",
    ".js",
    ".map",
    ".mp4",
    ".otf",
    ".png",
    ".svg",
    ".ttf",
    ".webp",
    ".woff",
    ".woff2",
    ".xls",
    ".xlsx",
    ".doc",
    ".docx",
    ".pdf",
}
LOW_VALUE_PATH_TOKENS = ("/static/", "/assets/", "/font/", "/fonts/", "/images/")
SENSITIVE_QUERY_KEYS = {"access_token", "token", "auth", "signature", "password", "session"}


class NucleiTool(BaseTool):
    spec = ToolSpec(
        name="nuclei",
        description="Run ProjectDiscovery nuclei with selected templates/tags and parse JSONL findings.",
        risk_level=RiskLevel.ACTIVE,
        timeout_seconds=60,
        requires_approval=True,
        active_target_required=True,
    )

    def validate_input(self, raw_input: dict[str, Any]) -> dict[str, Any]:
        url = normalize_url(raw_input)
        endpoint_urls = raw_input.get("endpoint_urls", [])
        if not isinstance(endpoint_urls, list):
            endpoint_urls = []
        tags = normalize_list(raw_input.get("tags"))
        severity = normalize_list(raw_input.get("severity"))
        tags, severity = split_tags_and_severity(tags, severity)
        return {
            "url": url,
            "endpoint_urls": [str(item) for item in endpoint_urls],
            "templates": normalize_list(raw_input.get("templates")),
            "tags": tags or DEFAULT_NUCLEI_TAGS,
            "exclude_tags": normalize_list(raw_input.get("exclude_tags")),
            "severity": severity or ["low", "medium", "high", "critical"],
            "rate_limit": int(raw_input.get("rate_limit", 2)),
            "max_targets": min(int(raw_input.get("max_targets", 10)), 10),
            "interactive_mode": bool(raw_input.get("interactive_mode", False)),
        }

    def run(self, tool_input: dict[str, Any], context: ToolCallContext) -> ToolResult:
        executable = find_nuclei()
        if not executable:
            return ToolResult.error(ToolErrorType.TOOL_MISSING, "ProjectDiscovery nuclei not found.")

        targets = select_targets(tool_input, context)
        if not targets:
            return ToolResult.error(ToolErrorType.OUT_OF_SCOPE, "No in-scope nuclei targets.")
        precheck = nuclei_precheck(tool_input, targets)
        if precheck:
            return ToolResult.skipped(ToolErrorType.PERMISSION_DENIED, precheck)

        stdout_parts = []
        stderr_parts = []
        timed_out_batches = 0
        failed_batches = []
        for batch in chunk_targets(targets, 5):
            command = build_nuclei_command(executable, tool_input, batch, context)
            try:
                completed = run_command(command, self.spec.timeout_seconds)
            except TimeoutError as exc:
                timed_out_batches += 1
                stderr_parts.append(str(exc))
                continue
            stdout_parts.append(completed.stdout)
            stderr_parts.append(completed.stderr)
            if completed.returncode != 0:
                failed_batches.append(
                    {
                        "targets": batch,
                        "returncode": completed.returncode,
                        "stderr": completed.stderr[-1000:],
                    }
                )
        combined_stdout = "\n".join(part for part in stdout_parts if part)
        combined_stderr = "\n".join(part for part in stderr_parts if part)
        if not combined_stdout and (timed_out_batches or failed_batches):
            return ToolResult.error(
                ToolErrorType.TIMEOUT if timed_out_batches else ToolErrorType.UNKNOWN,
                nuclei_failure_message(targets, timed_out_batches, failed_batches),
                stdout=combined_stdout,
                stderr=combined_stderr,
                output={
                    "observations": [
                        nuclei_run_observation(
                            tool_input,
                            targets,
                            timed_out_batches,
                            failed_batches,
                            partial=False,
                        )
                    ]
                },
            )
        parsed = parse_nuclei_jsonl(combined_stdout)
        parsed.setdefault("observations", []).append(
            nuclei_run_observation(
                tool_input,
                targets,
                timed_out_batches,
                failed_batches,
                partial=bool(timed_out_batches or failed_batches),
                findings=len(parsed.get("findings", [])),
            )
        )
        return ToolResult.ok(output=parsed, stdout=combined_stdout, stderr=combined_stderr)


def normalize_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [item.strip() for item in value.split(",") if item.strip()]
    if isinstance(value, list):
        return [str(item).strip() for item in value if str(item).strip()]
    return []


def split_tags_and_severity(tags: list[str], severity: list[str]) -> tuple[list[str], list[str]]:
    normalized_tags = []
    normalized_severity = list(severity)
    for tag in tags:
        lowered = tag.lower()
        if lowered in SEVERITY_VALUES:
            if lowered not in normalized_severity:
                normalized_severity.append(lowered)
            continue
        normalized_tags.append(tag)
    return normalized_tags, normalized_severity


def select_targets(tool_input: dict[str, Any], context: ToolCallContext) -> list[str]:
    urls = [tool_input["url"], *tool_input["endpoint_urls"]]
    selected = []
    seen = set()
    for url in urls:
        normalized = normalize_nuclei_target(url, context)
        if not normalized or normalized in seen:
            continue
        if classify_discovered_url(normalized, context.scope) != AssetScopeStatus.IN_SCOPE:
            continue
        seen.add(normalized)
        selected.append(normalized)
        if len(selected) >= int(tool_input["max_targets"]):
            break
    return selected


def chunk_targets(targets: list[str], size: int) -> list[list[str]]:
    return [targets[index : index + size] for index in range(0, len(targets), size)]


def nuclei_precheck(tool_input: dict[str, Any], targets: list[str]) -> str | None:
    if tool_input["templates"]:
        return None
    if bool(tool_input.get("interactive_mode")):
        return (
            "nuclei deferred: interactive agent mode requires explicit nuclei templates. "
            "Use nuclei-scan for long tag scans, or ask the Agent to verify a specific template family."
        )
    broad_tags = set(DEFAULT_NUCLEI_TAGS)
    requested_tags = {str(tag).lower() for tag in tool_input.get("tags", [])}
    if len(targets) > 3 and requested_tags and requested_tags <= broad_tags:
        return (
            "nuclei deferred: broad tag scan over multiple targets is too slow for interactive agent mode. "
            "Use explicit templates, narrow tags, or run nuclei-scan manually for a long scan."
        )
    return None


def nuclei_run_observation(
    tool_input: dict[str, Any],
    targets: list[str],
    timed_out_batches: int,
    failed_batches: list[dict[str, Any]],
    partial: bool,
    findings: int = 0,
) -> dict[str, Any]:
    return {
        "type": "nuclei_summary",
        "value": {
            "targets": len(targets),
            "templates": tool_input["templates"],
            "tags": tool_input["tags"],
            "exclude_tags": tool_input["exclude_tags"],
            "severity": tool_input["severity"],
            "findings": findings,
            "partial": partial,
            "timed_out_batches": timed_out_batches,
            "failed_batches": len(failed_batches),
        },
        "confidence": 1.0,
    }


def nuclei_failure_message(
    targets: list[str],
    timed_out_batches: int,
    failed_batches: list[dict[str, Any]],
) -> str:
    return (
        f"nuclei did not finish any batch; targets={len(targets)}, "
        f"timed_out_batches={timed_out_batches}, failed_batches={len(failed_batches)}"
    )


def normalize_nuclei_target(url: str, context: ToolCallContext | None = None) -> str | None:
    parsed = urlparse(str(url))
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        return None
    lowered_path = parsed.path.lower()
    if any(token in lowered_path for token in LOW_VALUE_PATH_TOKENS):
        return None
    suffix = Path(parsed.path).suffix.lower()
    if suffix in STATIC_EXTENSIONS:
        return None
    host = (parsed.hostname or "").lower()
    scope_host = context.scope.target.host if context else ""
    if host in {"example.com", "www.w3.org"} and host != scope_host:
        return None
    query_pairs = [
        (key, value)
        for key, value in parse_qsl(parsed.query, keep_blank_values=True)
        if key.lower() not in SENSITIVE_QUERY_KEYS and len(value) <= 80
    ]
    query = "&".join(f"{key}={value}" for key, value in query_pairs[:6])
    normalized = urlunparse(parsed._replace(query=query, fragment=""))
    if len(normalized) > 500:
        return None
    return normalized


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
        "-timeout",
        "8",
        "-retries",
        "0",
        "-c",
        "8",
        "-bs",
        "8",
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
