from __future__ import annotations

from typing import Iterable

from vuln_agent.tools.base import Tool


class ToolRegistry:
    def __init__(self) -> None:
        self._tools: dict[str, Tool] = {}
        self.plugin_errors: list[str] = []

    def register(self, tool: Tool) -> None:
        name = tool.spec.name
        if name in self._tools:
            raise ValueError(f"Tool already registered: {name}")
        self._tools[name] = tool

    def get(self, name: str) -> Tool:
        try:
            return self._tools[name]
        except KeyError as exc:
            raise KeyError(f"Tool not registered: {name}") from exc

    def list(self) -> list[Tool]:
        return [self._tools[name] for name in sorted(self._tools)]

    def names(self) -> list[str]:
        return [tool.spec.name for tool in self.list()]


def build_registry(tools: Iterable[Tool]) -> ToolRegistry:
    registry = ToolRegistry()
    for tool in tools:
        registry.register(tool)
    return registry
