from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.table import Table

from vuln_agent import __version__
from vuln_agent.config import load_config
from vuln_agent.llm import LLMConfigError, check_llm_connection
from vuln_agent.llm.client import api_key_display_value
from vuln_agent.memory import MemoryStore
from vuln_agent.runs import create_run, load_run
from vuln_agent.safety import RateLimit, RiskPolicy, ScopeError, build_scope


app = typer.Typer(
    name="vuln-agent",
    help="Command-line vulnerability discovery agent for authorized testing.",
    no_args_is_help=True,
)
console = Console()


def version_callback(value: bool) -> None:
    if value:
        console.print(f"vuln-agent {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: Annotated[
        bool,
        typer.Option("--version", callback=version_callback, is_eager=True, help="Show version."),
    ] = False,
) -> None:
    _ = version


@app.command()
def scan(
    target: Annotated[str, typer.Argument(help="Authorized URL, domain, IP, or asset label.")],
    config: Annotated[
        Path | None,
        typer.Option("--config", "-c", help="Path to config.yaml."),
    ] = None,
    authorized: Annotated[
        bool,
        typer.Option(
            "--authorized",
            help="Confirm you own the target or have explicit permission to test it.",
        ),
    ] = False,
) -> None:
    """Initialize a scan run for an authorized target."""

    app_config = load_config(config)
    if app_config.require_authorization_ack and not authorized:
        console.print(
            "[red]Refusing to initialize the scan without authorization confirmation.[/red]"
        )
        console.print("Re-run with [bold]--authorized[/bold] after confirming permission.")
        raise typer.Exit(code=2)

    try:
        scope = build_scope(target, app_config.safety)
        risk_policy = RiskPolicy.from_config(app_config.safety)
        rate_limit = RateLimit.from_config(app_config.safety)
    except (ScopeError, ValueError) as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=2) from exc

    record = create_run(
        target=scope.target.normalized,
        config=app_config,
        scope=scope.to_dict(),
        risk_policy=risk_policy.to_dict(),
        rate_limit=rate_limit.to_dict(),
    )

    table = Table(title="Scan Run Initialized")
    table.add_column("Field", style="bold")
    table.add_column("Value")
    table.add_row("run_id", record.run_id)
    table.add_row("target", record.target)
    table.add_row("status", record.status)
    table.add_row("discovery_mode", scope.mode)
    table.add_row("candidate_assets", "enabled" if scope.candidate_assets_enabled else "disabled")
    table.add_row("allowed_domains", ", ".join(scope.allowed_domains) or "-")
    table.add_row("allowed_ips", ", ".join(scope.allowed_ips) or "-")
    table.add_row("allowed_schemes", ", ".join(scope.allowed_schemes) or "-")
    table.add_row("port_policy", "any" if not scope.allowed_ports else "restricted")
    table.add_row("max_rps", str(rate_limit.max_requests_per_second))
    table.add_row("run_dir", str(record.run_dir))
    console.print(table)


@app.command()
def resume(
    run_id: Annotated[str, typer.Argument(help="Run id to resume.")],
    config: Annotated[
        Path | None,
        typer.Option("--config", "-c", help="Path to config.yaml."),
    ] = None,
) -> None:
    """Load an existing run and show its current metadata."""

    app_config = load_config(config)
    try:
        metadata = load_run(run_id, app_config)
    except FileNotFoundError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=1) from exc

    table = Table(title="Run Metadata")
    table.add_column("Field", style="bold")
    table.add_column("Value")
    for key in (
        "run_id",
        "target",
        "status",
        "created_at",
        "db_started_at",
        "db_finished_at",
        "run_dir",
        "config_source",
    ):
        table.add_row(key, str(metadata.get(key)))
    console.print(table)
    console.print("[yellow]Resume execution will be implemented in later stages.[/yellow]")


@app.command()
def report(
    run_id: Annotated[str, typer.Argument(help="Run id to report.")],
    config: Annotated[
        Path | None,
        typer.Option("--config", "-c", help="Path to config.yaml."),
    ] = None,
) -> None:
    """Show where a report will be generated for a run."""

    app_config = load_config(config)
    try:
        metadata = load_run(run_id, app_config)
    except FileNotFoundError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=1) from exc

    report_path = Path(str(metadata["run_dir"])) / "report.md"
    console.print(f"Report output path: [bold]{report_path}[/bold]")
    console.print("[yellow]Report generation will be implemented in later stages.[/yellow]")


@app.command("asset-scope")
def asset_scope(
    run_id: Annotated[str, typer.Argument(help="Run id that owns the asset.")],
    asset_id: Annotated[int, typer.Argument(help="Asset id to update.")],
    scope_status: Annotated[
        str,
        typer.Argument(help="New scope status: candidate, in_scope, or out_of_scope."),
    ],
    config: Annotated[
        Path | None,
        typer.Option("--config", "-c", help="Path to config.yaml."),
    ] = None,
) -> None:
    """Promote or exclude a discovered candidate asset."""

    app_config = load_config(config)
    db_path = app_config.runs_dir / run_id / "run.db"
    if not db_path.exists():
        console.print(f"[red]Run database not found: {db_path}[/red]")
        raise typer.Exit(code=1)

    store = MemoryStore(db_path)
    store.initialize()
    try:
        store.update_asset_scope_status_for_run(run_id, asset_id, scope_status)
    except ValueError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=2) from exc

    asset = store.fetch_one(
        """
        SELECT id, host, ip, port, scheme, scope_status, source
        FROM assets
        WHERE id = ? AND run_id = ?
        """,
        (asset_id, run_id),
    )

    table = Table(title="Asset Scope Updated")
    table.add_column("Field", style="bold")
    table.add_column("Value")
    for key in ("id", "host", "ip", "port", "scheme", "scope_status", "source"):
        table.add_row(key, str(asset.get(key) if asset else None))
    console.print(table)


@app.command("llm-test")
def llm_test(
    config: Annotated[
        Path | None,
        typer.Option("--config", "-c", help="Path to config.yaml."),
    ] = None,
) -> None:
    """Verify that the configured LLM provider can be reached."""

    try:
        app_config = load_config(config)
    except ValueError as exc:
        console.print(f"[red]{exc}[/red]")
        console.print("Check your .env values and config.yaml placeholders.")
        raise typer.Exit(code=2) from exc

    llm_config = app_config.llm
    provider = str(llm_config.get("provider", "openai"))
    model = str(llm_config.get("model", "gpt-5.5"))

    table = Table(title="LLM Configuration")
    table.add_column("Field", style="bold")
    table.add_column("Value")
    table.add_row("provider", provider)
    table.add_row("model", model)
    table.add_row("api_key", api_key_display_value(str(llm_config.get("api_key", ""))))
    table.add_row("base_url", str(llm_config.get("base_url", "")))
    console.print(table)

    try:
        result = check_llm_connection(llm_config)
    except LLMConfigError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=2) from exc

    if result.status != "ok":
        console.print(f"[red]LLM status: {result.status}[/red]")
        console.print(result.message)
        raise typer.Exit(code=1)

    console.print(f"[green]LLM status: {result.status}[/green]")
    console.print(f"Response: {result.message}")


@app.command()
def tools() -> None:
    """List tool registry status."""

    table = Table(title="Registered Tools")
    table.add_column("Tool")
    table.add_column("Status")
    table.add_column("Notes")
    table.add_row("tool-registry", "pending", "Implemented in stage 3.")
    table.add_row("web_probe", "pending", "Implemented in stage 4.")
    table.add_row("katana", "pending", "Implemented in stage 5.")
    table.add_row("nuclei", "pending", "Implemented in stage 7.")
    console.print(table)
