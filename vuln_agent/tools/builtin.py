from __future__ import annotations

from pathlib import Path
from typing import Any

from vuln_agent.safety import RiskLevel
from vuln_agent.tools.asset_discovery import AssetDiscoveryTool
from vuln_agent.tools.base import BaseTool, ToolCallContext, ToolResult, ToolSpec
from vuln_agent.tools.advanced_vuln import AdvancedVulnScanTool
from vuln_agent.tools.business_logic import BusinessLogicTool
from vuln_agent.tools.crawl import KatanaTool, PlaywrightCrawlerTool, SiteCrawlTool, SwaggerProbeTool
from vuln_agent.tools.external import NmapTool, PortScanTool, ProjectDiscoveryHttpxTool
from vuln_agent.tools.llm_payload_probe import LLMPayloadProbeTool
from vuln_agent.tools.nuclei import NucleiTool
from vuln_agent.tools.plugins import load_plugin_tools
from vuln_agent.tools.safe_scan import SafeScanTool
from vuln_agent.tools.registry import ToolRegistry
from vuln_agent.tools.recon import (
    DnsProbeTool,
    RobotsProbeTool,
    SitemapProbeTool,
    TlsProbeTool,
    WebProbeTool,
)


class EchoDiscoveryTool(BaseTool):
    spec = ToolSpec(
        name="echo_discovery",
        description="Stage 3 test discovery tool that emits assets and observations.",
        risk_level=RiskLevel.PASSIVE,
        timeout_seconds=5,
    )

    def validate_input(self, raw_input: dict[str, Any]) -> dict[str, Any]:
        host = str(raw_input.get("host", "")).strip()
        if not host:
            raise ValueError("host is required.")
        return {
            "host": host,
            "scheme": str(raw_input.get("scheme", "https")),
            "port": raw_input.get("port"),
        }

    def run(self, tool_input: dict[str, Any], context: ToolCallContext) -> ToolResult:
        scheme = tool_input["scheme"]
        host = tool_input["host"]
        port = tool_input.get("port")
        url = f"{scheme}://{host}"
        if port:
            url = f"{url}:{port}"
        return ToolResult.ok(
            output={
                "assets": [
                    {
                        "host": host,
                        "scheme": scheme,
                        "port": port,
                        "url": url,
                        "service": "http",
                    }
                ],
                "observations": [
                    {
                        "type": "stage3_echo",
                        "value": {"url": url},
                        "confidence": 1.0,
                    }
                ],
            },
            stdout=f"discovered {url}\n",
        )


class ActiveScopeCheckTool(BaseTool):
    spec = ToolSpec(
        name="active_scope_check",
        description="Stage 3 active test placeholder that requires an in-scope URL.",
        risk_level=RiskLevel.ACTIVE,
        timeout_seconds=5,
        requires_approval=True,
        active_target_required=True,
    )

    def validate_input(self, raw_input: dict[str, Any]) -> dict[str, Any]:
        url = str(raw_input.get("url", "")).strip()
        if not url:
            raise ValueError("url is required.")
        return {"url": url}

    def run(self, tool_input: dict[str, Any], context: ToolCallContext) -> ToolResult:
        return ToolResult.ok(
            output={
                "endpoints": [
                    {
                        "method": "GET",
                        "url": tool_input["url"],
                        "status_code": 200,
                    }
                ]
            },
            stdout=f"active scope check passed for {tool_input['url']}\n",
        )


class FailingTool(BaseTool):
    spec = ToolSpec(
        name="failing_tool",
        description="Stage 3 test tool that raises an exception for error handling checks.",
        risk_level=RiskLevel.PASSIVE,
        timeout_seconds=5,
    )

    def run(self, tool_input: dict[str, Any], context: ToolCallContext) -> ToolResult:
        raise RuntimeError("intentional tool failure")


def default_registry() -> ToolRegistry:
    registry = ToolRegistry()
    registry.register(EchoDiscoveryTool())
    registry.register(ActiveScopeCheckTool())
    registry.register(AssetDiscoveryTool())
    registry.register(FailingTool())
    registry.register(WebProbeTool())
    registry.register(DnsProbeTool())
    registry.register(RobotsProbeTool())
    registry.register(SitemapProbeTool())
    registry.register(TlsProbeTool())
    registry.register(SiteCrawlTool())
    registry.register(SwaggerProbeTool())
    registry.register(PlaywrightCrawlerTool())
    registry.register(KatanaTool())
    registry.register(ProjectDiscoveryHttpxTool())
    registry.register(NmapTool())
    registry.register(PortScanTool())
    registry.register(NucleiTool())
    registry.register(LLMPayloadProbeTool())
    registry.register(SafeScanTool())
    registry.register(AdvancedVulnScanTool())
    registry.register(BusinessLogicTool())
    bundled_plugins = Path(__file__).resolve().parents[2] / "plugins"
    load_plugin_tools(registry, [bundled_plugins])
    return registry
