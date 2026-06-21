from pathlib import Path

from vuln_agent.config import load_config
from vuln_agent.memory import MemoryStore
from vuln_agent.runs import create_run
from vuln_agent.safety import RiskPolicy, build_scope
from vuln_agent.tools import ToolCallContext, ToolExecutor, ToolStatus, default_registry


def test_default_registry_loads_plugin_tool_from_env_path(tmp_path: Path, monkeypatch) -> None:
    plugin_dir = tmp_path / "plugins"
    plugin_dir.mkdir()
    (plugin_dir / "demo_plugin.py").write_text(
        """
from vuln_agent.safety import RiskLevel
from vuln_agent.tools.base import BaseTool, ToolCallContext, ToolResult, ToolSpec


class DemoPluginTool(BaseTool):
    spec = ToolSpec(
        name="demo_plugin_tool",
        description="Test plugin tool.",
        risk_level=RiskLevel.PASSIVE,
        timeout_seconds=5,
    )

    def run(self, tool_input: dict, context: ToolCallContext) -> ToolResult:
        return ToolResult.ok(output={"observations": [{"type": "plugin_demo", "value": {"ok": True}, "confidence": 1.0}]})


def register_tools(registry):
    registry.register(DemoPluginTool())
""",
        encoding="utf-8",
    )
    monkeypatch.setenv("VULN_AGENT_PLUGIN_PATH", str(plugin_dir))

    registry = default_registry()

    assert "demo_plugin_tool" in registry.names()
    assert registry.plugin_errors == []


def test_plugin_tool_can_run_through_executor_and_persist(tmp_path: Path, monkeypatch) -> None:
    plugin_dir = tmp_path / "plugins"
    plugin_dir.mkdir()
    (plugin_dir / "demo_plugin.py").write_text(
        """
from vuln_agent.safety import RiskLevel
from vuln_agent.tools.base import BaseTool, ToolCallContext, ToolResult, ToolSpec


class DemoPluginTool(BaseTool):
    spec = ToolSpec(
        name="demo_plugin_tool",
        description="Test plugin tool.",
        risk_level=RiskLevel.PASSIVE,
        timeout_seconds=5,
    )

    def run(self, tool_input: dict, context: ToolCallContext) -> ToolResult:
        return ToolResult.ok(output={"observations": [{"type": "plugin_demo", "value": {"ok": True}, "confidence": 1.0}]})


def get_tools():
    return [DemoPluginTool()]
""",
        encoding="utf-8",
    )
    monkeypatch.setenv("VULN_AGENT_PLUGIN_PATH", str(plugin_dir))
    config = load_config(project_root=tmp_path)
    scope = build_scope("https://example.com", config.safety)
    record = create_run("https://example.com", config, scope=scope.to_dict())
    store = MemoryStore(record.db_path)
    context = ToolCallContext(record.run_id, record.run_dir, scope)

    execution = ToolExecutor(default_registry(), store, RiskPolicy.from_config(config.safety)).execute(
        "demo_plugin_tool",
        {},
        context,
    )

    observation = store.fetch_one(
        "SELECT source_tool, type FROM observations WHERE run_id = ? AND source_tool = ?",
        (record.run_id, "demo_plugin_tool"),
    )
    assert execution.result.status == ToolStatus.OK
    assert observation == {"source_tool": "demo_plugin_tool", "type": "plugin_demo"}
