from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from collections.abc import Callable
from pathlib import Path
from typing import Any

from vuln_agent.config import AppConfig
from vuln_agent.memory import MemoryStore
from vuln_agent.safety.scope import Scope


class WorkflowNode(StrEnum):
    INIT = "INIT"
    SCOPE_CHECK = "SCOPE_CHECK"
    PASSIVE_RECON = "PASSIVE_RECON"
    ACTIVE_RECON = "ACTIVE_RECON"
    CRAWL = "CRAWL"
    SURFACE_MODEL = "SURFACE_MODEL"
    SCAN_PLAN = "SCAN_PLAN"
    SAFE_SCAN = "SAFE_SCAN"
    BUSINESS_SCAN = "BUSINESS_SCAN"
    VERIFY = "VERIFY"
    TRIAGE = "TRIAGE"
    REPORT = "REPORT"
    DONE = "DONE"
    ERROR_RECOVERY = "ERROR_RECOVERY"


WORKFLOW_ORDER = (
    WorkflowNode.INIT,
    WorkflowNode.SCOPE_CHECK,
    WorkflowNode.PASSIVE_RECON,
    WorkflowNode.ACTIVE_RECON,
    WorkflowNode.CRAWL,
    WorkflowNode.SURFACE_MODEL,
    WorkflowNode.SCAN_PLAN,
    WorkflowNode.SAFE_SCAN,
    WorkflowNode.BUSINESS_SCAN,
    WorkflowNode.VERIFY,
    WorkflowNode.TRIAGE,
    WorkflowNode.REPORT,
    WorkflowNode.DONE,
)


@dataclass
class WorkflowOptions:
    approved_active: bool = False
    external_tools: bool = False
    run_nuclei: bool = False
    prefer_browser_crawl: bool = False
    spa_url: str | None = None
    fail_at: WorkflowNode | None = None


@dataclass
class WorkflowState:
    run_id: str
    target: str
    run_dir: Path
    store: MemoryStore
    config: AppConfig
    scope: Scope
    options: WorkflowOptions = field(default_factory=WorkflowOptions)
    progress_callback: Callable[[dict[str, Any]], None] | None = None
    current_node: WorkflowNode = WorkflowNode.INIT
    completed_nodes: list[str] = field(default_factory=list)
    error: dict[str, Any] | None = None

    def node_input(self, node: WorkflowNode) -> dict[str, Any]:
        return {
            "target": self.target,
            "approved_active": self.options.approved_active,
            "external_tools": self.options.external_tools,
            "run_nuclei": self.options.run_nuclei,
            "prefer_browser_crawl": self.options.prefer_browser_crawl,
            "spa_url": self.options.spa_url,
            "node": node.value,
        }
