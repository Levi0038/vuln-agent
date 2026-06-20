"""Tool adapters, registry, and execution framework."""

from vuln_agent.tools.base import (
    BaseTool,
    ToolCallContext,
    ToolErrorType,
    ToolResult,
    ToolSpec,
    ToolStatus,
)
from vuln_agent.tools.builtin import default_registry
from vuln_agent.tools.executor import ToolExecution, ToolExecutor
from vuln_agent.tools.registry import ToolRegistry

__all__ = [
    "BaseTool",
    "ToolCallContext",
    "ToolErrorType",
    "ToolExecution",
    "ToolExecutor",
    "ToolRegistry",
    "ToolResult",
    "ToolSpec",
    "ToolStatus",
    "default_registry",
]
