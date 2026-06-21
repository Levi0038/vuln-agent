from __future__ import annotations

import sys

from vuln_agent.cli import app


KNOWN_COMMANDS = {
    "agent",
    "agent-run",
    "asset-scope",
    "business-scan",
    "compare",
    "crawl",
    "finding-feedback",
    "llm-test",
    "nuclei-scan",
    "openapi-import",
    "recon",
    "report",
    "resume",
    "safe-scan",
    "scan",
    "surface",
    "tool-run",
    "tools",
}

GLOBAL_OPTIONS = {
    "--help",
    "-h",
    "--version",
    "--install-completion",
    "--show-completion",
}


def normalize_argv(argv: list[str]) -> list[str]:
    if len(argv) <= 1:
        return [argv[0], "agent"]
    first = argv[1]
    if first in GLOBAL_OPTIONS or first in KNOWN_COMMANDS:
        return argv
    if first.startswith("-"):
        return argv
    return [argv[0], "agent", *argv[1:]]


def main() -> None:
    sys.argv = normalize_argv(sys.argv)
    app(prog_name="vuln-agent")
