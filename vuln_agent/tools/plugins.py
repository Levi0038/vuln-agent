from __future__ import annotations

import importlib.util
import os
from pathlib import Path
from typing import Any, Iterable

from vuln_agent.tools.registry import ToolRegistry


def load_plugin_tools(
    registry: ToolRegistry,
    plugin_paths: Iterable[str | Path] | None = None,
    *,
    strict: bool = False,
) -> None:
    for path in collect_plugin_paths(plugin_paths):
        try:
            module = load_plugin_module(path)
            if hasattr(module, "register_tools"):
                module.register_tools(registry)
                continue
            if hasattr(module, "get_tools"):
                for tool in module.get_tools():
                    registry.register(tool)
                continue
            raise ValueError(f"Plugin does not expose register_tools or get_tools: {path}")
        except Exception as exc:
            if strict:
                raise
            registry.plugin_errors.append(f"{path}: {exc}")


def collect_plugin_paths(plugin_paths: Iterable[str | Path] | None = None) -> list[Path]:
    raw_paths = [Path(item) for item in plugin_paths or []]
    env_value = os.getenv("VULN_AGENT_PLUGIN_PATH", "")
    if env_value:
        raw_paths.extend(Path(item) for item in env_value.split(os.pathsep) if item)
    files = []
    seen: set[Path] = set()
    for path in raw_paths:
        if path.is_file() and path.suffix == ".py":
            resolved = path.resolve()
            if resolved not in seen:
                files.append(path)
                seen.add(resolved)
        elif path.is_dir():
            for item in sorted(item for item in path.glob("*.py") if item.name != "__init__.py"):
                resolved = item.resolve()
                if resolved not in seen:
                    files.append(item)
                    seen.add(resolved)
    return files


def load_plugin_module(path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(f"vuln_agent_plugin_{path.stem}", path)
    if spec is None or spec.loader is None:
        raise ValueError(f"Unable to load plugin: {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module
