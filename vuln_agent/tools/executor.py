from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from vuln_agent.analysis.confidence import confidence_from_status
from vuln_agent.analysis.finding import apply_verification, normalize_finding
from vuln_agent.analysis.verifier import verify_finding
from vuln_agent.memory import MemoryStore
from vuln_agent.safety import RiskPolicy, Scope, classify_discovered_url
from vuln_agent.safety.scope import AssetScopeStatus
from vuln_agent.tools.base import ToolCallContext, ToolErrorType, ToolResult, ToolStatus
from vuln_agent.tools.registry import ToolRegistry


@dataclass(frozen=True)
class ToolExecution:
    tool_run_id: int
    result: ToolResult
    stdout_path: str | None = None
    stderr_path: str | None = None


class ToolExecutor:
    def __init__(
        self,
        registry: ToolRegistry,
        store: MemoryStore,
        risk_policy: RiskPolicy,
    ) -> None:
        self.registry = registry
        self.store = store
        self.risk_policy = risk_policy

    def execute(
        self,
        tool_name: str,
        raw_input: dict[str, Any],
        context: ToolCallContext,
    ) -> ToolExecution:
        try:
            tool = self.registry.get(tool_name)
        except KeyError:
            result = ToolResult.skipped(
                ToolErrorType.TOOL_MISSING,
                f"Tool not registered: {tool_name}",
            )
            return self._record_missing_tool(tool_name, raw_input, result, context)

        try:
            tool_input = tool.validate_input(raw_input)
        except Exception as exc:
            result = ToolResult.error(ToolErrorType.PARSER_ERROR, str(exc))
            return self._record_result(tool.spec.name, raw_input, result, context)

        preflight_result = self._preflight(tool.spec, tool_input, context)
        if preflight_result is not None:
            return self._record_result(tool.spec.name, tool_input, preflight_result, context)

        tool_run_id = self.store.start_tool_run(
            run_id=context.run_id,
            tool_name=tool.spec.name,
            input_json=tool_input,
        )

        try:
            result = tool.run(tool_input, context)
        except TimeoutError as exc:
            result = ToolResult.error(ToolErrorType.TIMEOUT, str(exc) or "Tool timed out.")
        except ConnectionError as exc:
            result = ToolResult.error(ToolErrorType.NETWORK_ERROR, str(exc))
        except Exception as exc:
            result = ToolResult.error(ToolErrorType.UNKNOWN, str(exc))

        stdout_path, stderr_path = self._write_artifacts(tool_run_id, tool.spec.name, result, context)
        persistence_summary = self._persist_result_entities(tool.spec.name, tool_run_id, result, context)
        if result.output is not None:
            result.output.setdefault("persistence", persistence_summary)
        self.store.finish_tool_run(
            tool_run_id,
            status=result.status.value,
            stdout_path=stdout_path,
            stderr_path=stderr_path,
            parsed_json=result.to_parsed_json(),
            error_type=result.error_type.value if result.error_type else None,
        )
        return ToolExecution(
            tool_run_id=tool_run_id,
            result=result,
            stdout_path=stdout_path,
            stderr_path=stderr_path,
        )

    def _preflight(
        self,
        spec: Any,
        tool_input: dict[str, Any],
        context: ToolCallContext,
    ) -> ToolResult | None:
        if not self.risk_policy.is_allowed(spec.risk_level):
            return ToolResult.skipped(
                ToolErrorType.PERMISSION_DENIED,
                f"Risk level is not allowed: {spec.risk_level.value}",
            )
        if spec.requires_approval and not context.approved:
            return ToolResult.skipped(
                ToolErrorType.PERMISSION_DENIED,
                f"Tool requires approval: {spec.name}",
            )
        if spec.active_target_required or spec.target_scope_required:
            target_url = extract_scope_target(tool_input)
            if not target_url:
                return ToolResult.error(
                    ToolErrorType.PARSER_ERROR,
                    "Tool input must include url or target for scope checking.",
                )
            target_scope = classify_discovered_url(target_url, context.scope)
            if target_scope == AssetScopeStatus.OUT_OF_SCOPE:
                return ToolResult.skipped(
                    ToolErrorType.OUT_OF_SCOPE,
                    f"Target is out of scope: {target_url}",
                )
            if spec.active_target_required and target_scope != AssetScopeStatus.IN_SCOPE:
                return ToolResult.skipped(
                    ToolErrorType.OUT_OF_SCOPE,
                    f"Active target is not in scope: {target_url}",
                )
        return None

    def _record_missing_tool(
        self,
        tool_name: str,
        raw_input: dict[str, Any],
        result: ToolResult,
        context: ToolCallContext,
    ) -> ToolExecution:
        return self._record_result(tool_name, raw_input, result, context)

    def _record_result(
        self,
        tool_name: str,
        tool_input: dict[str, Any],
        result: ToolResult,
        context: ToolCallContext,
    ) -> ToolExecution:
        tool_run_id = self.store.insert_tool_run(
            run_id=context.run_id,
            tool_name=tool_name,
            input_json=tool_input,
            status=result.status.value,
            parsed_json=result.to_parsed_json(),
            error_type=result.error_type.value if result.error_type else None,
        )
        persistence_summary = self._persist_result_entities(tool_name, tool_run_id, result, context)
        result.output.setdefault("persistence", persistence_summary)
        return ToolExecution(tool_run_id=tool_run_id, result=result)

    def _write_artifacts(
        self,
        tool_run_id: int,
        tool_name: str,
        result: ToolResult,
        context: ToolCallContext,
    ) -> tuple[str | None, str | None]:
        artifact_dir = Path(context.run_dir) / "artifacts" / "tool_runs"
        artifact_dir.mkdir(parents=True, exist_ok=True)

        stdout_path = None
        stderr_path = None
        if result.stdout:
            stdout_path = f"artifacts/tool_runs/{tool_run_id}-{tool_name}.stdout.txt"
            (Path(context.run_dir) / stdout_path).write_text(result.stdout, encoding="utf-8")
            self.store.insert_artifact(
                context.run_id,
                "stdout",
                stdout_path,
                f"{tool_name} stdout",
                tool_run_id=tool_run_id,
            )
        if result.stderr:
            stderr_path = f"artifacts/tool_runs/{tool_run_id}-{tool_name}.stderr.txt"
            (Path(context.run_dir) / stderr_path).write_text(result.stderr, encoding="utf-8")
            self.store.insert_artifact(
                context.run_id,
                "stderr",
                stderr_path,
                f"{tool_name} stderr",
                tool_run_id=tool_run_id,
            )
        return stdout_path, stderr_path

    def _persist_result_entities(
        self,
        tool_name: str,
        tool_run_id: int,
        result: ToolResult,
        context: ToolCallContext,
    ) -> dict[str, int]:
        summary = {
            "assets": 0,
            "endpoints": 0,
            "parameters": 0,
            "observations": 0,
            "findings_raw": len([item for item in result.output.get("findings", []) if isinstance(item, dict)]),
            "findings_persisted": 0,
            "findings_merged_or_updated": 0,
        }
        for asset in result.output.get("assets", []):
            if isinstance(asset, dict):
                self._insert_asset(tool_name, asset, context)
                summary["assets"] += 1
        for endpoint in result.output.get("endpoints", []):
            if isinstance(endpoint, dict):
                self.store.insert_endpoint(
                    run_id=context.run_id,
                    method=str(endpoint.get("method", "GET")),
                    url=str(endpoint["url"]),
                    status_code=endpoint.get("status_code"),
                    source=tool_name,
                )
                summary["endpoints"] += 1
        for parameter in result.output.get("parameters", []):
            if isinstance(parameter, dict):
                self._insert_parameter(tool_name, parameter, context)
                summary["parameters"] += 1
        for observation in result.output.get("observations", []):
            if isinstance(observation, dict):
                self.store.insert_observation(
                    run_id=context.run_id,
                    source_tool=tool_name,
                    observation_type=str(observation.get("type", "generic")),
                    value=dict(observation.get("value", {})),
                    confidence=float(observation.get("confidence", 0.0)),
                )
                summary["observations"] += 1
        for finding in result.output.get("findings", []):
            if isinstance(finding, dict):
                normalized = normalize_finding(finding)
                verification = verify_finding(normalized.as_dict())
                final_finding = apply_verification(
                    normalized,
                    verification.status,
                    verification.note,
                )
                endpoint_id = finding.get("endpoint_id")
                if endpoint_id is None and final_finding.url:
                    endpoint_row = self.store.fetch_one(
                        """
                        SELECT id
                        FROM endpoints
                        WHERE run_id = ? AND url = ?
                        ORDER BY id DESC
                        LIMIT 1
                        """,
                        (context.run_id, final_finding.url),
                    )
                    if endpoint_row:
                        endpoint_id = int(endpoint_row["id"])
                existing = None
                if final_finding.dedup_key or final_finding.evidence_hash:
                    existing = self.store.fetch_one(
                        """
                        SELECT id
                        FROM findings
                        WHERE run_id = ? AND (dedup_key = ? OR evidence_hash = ?)
                        ORDER BY id
                        LIMIT 1
                        """,
                        (context.run_id, final_finding.dedup_key, final_finding.evidence_hash),
                    )
                self.store.insert_finding(
                    run_id=context.run_id,
                    title=final_finding.title,
                    severity=final_finding.severity,
                    confidence=confidence_from_status(final_finding.status),
                    evidence=final_finding.evidence,
                    status=final_finding.status,
                    url=final_finding.url,
                    endpoint_id=int(endpoint_id) if endpoint_id is not None else None,
                    tool_run_id=tool_run_id,
                    dedup_key=final_finding.dedup_key,
                    evidence_hash=final_finding.evidence_hash,
                    verification_note=verification.note,
                    verified=verification.status is not None,
                )
                if existing:
                    summary["findings_merged_or_updated"] += 1
                else:
                    summary["findings_persisted"] += 1
        return summary

    def _insert_asset(
        self,
        tool_name: str,
        asset: dict[str, Any],
        context: ToolCallContext,
    ) -> None:
        host = asset.get("host")
        url = asset.get("url")
        if not host and url:
            host = urlparse(str(url)).hostname
        if not host:
            return
        scope_status = str(asset.get("scope_status") or self._classify_asset(asset, context))
        self.store.insert_asset(
            run_id=context.run_id,
            host=str(host),
            source=tool_name,
            scope_status=scope_status,
            ip=asset.get("ip"),
            port=asset.get("port"),
            scheme=asset.get("scheme"),
            service=asset.get("service"),
            title=asset.get("title"),
            tech=asset.get("tech") if isinstance(asset.get("tech"), dict) else None,
        )

    def _insert_parameter(
        self,
        tool_name: str,
        parameter: dict[str, Any],
        context: ToolCallContext,
    ) -> None:
        url = parameter.get("url")
        name = parameter.get("name")
        if not url or not name:
            return
        method = str(parameter.get("method", "GET")).upper()
        endpoint = self.store.fetch_one(
            """
            SELECT id
            FROM endpoints
            WHERE run_id = ? AND method = ? AND url = ?
            ORDER BY id DESC
            LIMIT 1
            """,
            (context.run_id, method, str(url)),
        )
        endpoint_id = None
        if endpoint:
            endpoint_id = int(endpoint["id"])
        else:
            endpoint_id = self.store.insert_endpoint(
                run_id=context.run_id,
                method=method,
                url=str(url),
                source=tool_name,
            )
        self.store.insert_parameter(
            endpoint_id=endpoint_id,
            name=str(name),
            location=str(parameter.get("location", "query")),
            sample_value=parameter.get("sample_value"),
            inferred_type=parameter.get("inferred_type"),
        )

    def _classify_asset(self, asset: dict[str, Any], context: ToolCallContext) -> str:
        url = asset.get("url")
        if url:
            return classify_discovered_url(str(url), context.scope).value
        scheme = str(asset.get("scheme") or context.scope.target.scheme or "https")
        host = str(asset.get("host", ""))
        port = asset.get("port")
        target = f"{scheme}://{host}"
        if port:
            target = f"{target}:{port}"
        return classify_discovered_url(target, context.scope).value


def extract_scope_target(tool_input: dict[str, Any]) -> str:
    direct = str(tool_input.get("url") or tool_input.get("target") or "")
    if direct:
        return direct
    probes = tool_input.get("probes")
    if isinstance(probes, list):
        for probe in probes:
            if isinstance(probe, dict) and probe.get("url"):
                return str(probe["url"])
    return ""
