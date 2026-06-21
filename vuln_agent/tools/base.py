from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any, Protocol

from vuln_agent.safety import RiskLevel, Scope


class ToolErrorType(StrEnum):
    TIMEOUT = "timeout"
    NETWORK_ERROR = "network_error"
    PARSER_ERROR = "parser_error"
    RATE_LIMITED = "rate_limited"
    OUT_OF_SCOPE = "out_of_scope"
    TOOL_MISSING = "tool_missing"
    PERMISSION_DENIED = "permission_denied"
    UNKNOWN = "unknown"


class ToolStatus(StrEnum):
    OK = "ok"
    ERROR = "error"
    SKIPPED = "skipped"


@dataclass(frozen=True)
class ToolSpec:
    name: str
    description: str
    risk_level: RiskLevel
    timeout_seconds: int
    requires_approval: bool = False
    active_target_required: bool = False
    target_scope_required: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "risk_level": self.risk_level.value,
            "timeout_seconds": self.timeout_seconds,
            "requires_approval": self.requires_approval,
            "active_target_required": self.active_target_required,
            "target_scope_required": self.target_scope_required,
        }


@dataclass(frozen=True)
class ToolCallContext:
    run_id: str
    run_dir: Any
    scope: Scope
    approved: bool = False
    auth_profiles: dict[str, Any] | None = None


@dataclass(frozen=True)
class ToolResult:
    status: ToolStatus
    output: dict[str, Any] = field(default_factory=dict)
    stdout: str = ""
    stderr: str = ""
    error_type: ToolErrorType | None = None
    message: str | None = None

    @classmethod
    def ok(
        cls,
        output: dict[str, Any] | None = None,
        stdout: str = "",
        stderr: str = "",
    ) -> "ToolResult":
        return cls(status=ToolStatus.OK, output=output or {}, stdout=stdout, stderr=stderr)

    @classmethod
    def error(
        cls,
        error_type: ToolErrorType,
        message: str,
        output: dict[str, Any] | None = None,
        stdout: str = "",
        stderr: str = "",
    ) -> "ToolResult":
        return cls(
            status=ToolStatus.ERROR,
            output=output or {},
            stdout=stdout,
            stderr=stderr,
            error_type=error_type,
            message=message,
        )

    @classmethod
    def skipped(cls, error_type: ToolErrorType, message: str) -> "ToolResult":
        return cls(status=ToolStatus.SKIPPED, error_type=error_type, message=message)

    def to_parsed_json(self) -> dict[str, Any]:
        return {
            "status": self.status.value,
            "output": self.output,
            "message": self.message,
        }


class Tool(Protocol):
    spec: ToolSpec

    def validate_input(self, raw_input: dict[str, Any]) -> dict[str, Any]:
        ...

    def run(self, tool_input: dict[str, Any], context: ToolCallContext) -> ToolResult:
        ...


class BaseTool:
    spec: ToolSpec

    def validate_input(self, raw_input: dict[str, Any]) -> dict[str, Any]:
        return dict(raw_input)
