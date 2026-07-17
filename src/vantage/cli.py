"""Vantage command-line interface (Typer).

Wires the pipeline together: parse ports/targets -> enforce guardrails -> audit
log -> async scan -> fingerprint open ports -> match CVEs -> render. All
side-effecting policy (blocking, warnings) is handled here; the underlying
modules stay pure and testable.
"""

from __future__ import annotations

import asyncio
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console

from vantage import __version__
from vantage.audit import log_scan
from vantage.cve import CVEDataSource, LocalJSONSource, match_cves
from vantage.fingerprint import fingerprint_banner, grab_banner
from vantage.guardrails import (
    DEFAULT_CONCURRENCY,
    DEFAULT_MIN_DELAY,
    DEFAULT_TIMEOUT,
    WARNING_TEXT,
    authorize,
    block_message,
    clamp_concurrency,
)
from vantage.models import HostResult, PortState, ScanConfig, ScanResult
from vantage.report import render_report, to_json
from vantage.scanner import scan_hosts, throughput
from vantage.targets import TargetError, expand_targets, parse_ports

# A curated set of common ports for a fast default scan; override with -p.
DEFAULT_PORTS = "21,22,23,25,53,80,110,143,443,445,993,995,3306,3389,5432,6379,8000,8080,8443"

app = typer.Typer(
    add_completion=False,
    help="Async network reconnaissance and vulnerability-flagging scanner.",
    no_args_is_help=True,
)

_out = Console()
_err = Console(stderr=True)


def _force_utf8_stdio() -> None:
    """Best-effort switch stdout/stderr to UTF-8 so rich glyphs render.

    On Windows the console/pipe often defaults to a legacy code page (cp1252),
    which turns box-drawing and ellipsis characters into mojibake. Reconfiguring
    is a no-op on streams that don't support it (e.g. test capture buffers).
    """
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            try:
                reconfigure(encoding="utf-8", errors="replace")
            except (ValueError, OSError):  # pragma: no cover - platform dependent
                pass


@app.command()
def version() -> None:
    """Print the Vantage version."""
    typer.echo(f"vantage {__version__}")


@app.command()
def scan(
    target: str = typer.Argument(..., help="Target IP, hostname, or CIDR range."),
    ports: str = typer.Option(
        DEFAULT_PORTS, "--ports", "-p", help="Ports: e.g. '22,80,443' or '1-1024'."
    ),
    concurrency: int = typer.Option(
        DEFAULT_CONCURRENCY, "--concurrency", "-c", help="Max simultaneous connections."
    ),
    timeout: float = typer.Option(
        DEFAULT_TIMEOUT, "--timeout", "-t", help="Per-connection timeout (seconds)."
    ),
    min_delay: float = typer.Option(
        DEFAULT_MIN_DELAY, "--min-delay", help="Min delay before each connect (seconds)."
    ),
    authorized: bool = typer.Option(
        False, "--authorized", help="Permit scanning targets outside private ranges."
    ),
    output: str = typer.Option(
        "table", "--output", "-o", help="Output format: table | json."
    ),
    no_banner: bool = typer.Option(
        False, "--no-banner", help="Skip banner grabbing / fingerprinting."
    ),
    no_cve: bool = typer.Option(False, "--no-cve", help="Skip CVE matching."),
    audit_log: Optional[Path] = typer.Option(
        None, "--audit-log", help="Override the audit log path."
    ),
) -> None:
    """Scan TARGET for open ports, fingerprint services, and flag known CVEs."""
    _force_utf8_stdio()
    if output not in ("table", "json"):
        _err.print(f"[red]Invalid --output {output!r}; use 'table' or 'json'.[/red]")
        raise typer.Exit(code=2)

    # 1. Parse ports and expand the target.
    try:
        port_list = parse_ports(ports)
        hosts = expand_targets(target)
    except TargetError as exc:
        _err.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(code=2)

    # 2. Enforce guardrails BEFORE any network contact.
    decision = authorize(hosts, authorized)
    if decision.is_blocked:
        _err.print(f"[bold red]{block_message(decision)}[/bold red]")
        raise typer.Exit(code=3)
    if decision.needs_warning:
        _err.print(f"[bold yellow]! {WARNING_TEXT}[/bold yellow]")

    # 3. Build the effective config.
    config = ScanConfig(
        ports=port_list,
        concurrency=clamp_concurrency(concurrency),
        timeout=timeout,
        min_delay=min_delay,
        authorized=authorized,
        do_banner=not no_banner,
        do_cve=not no_cve,
    )

    # 4. Audit-log the invocation.
    log_scan(hosts, config, path=audit_log)

    # 5. Run the scan pipeline.
    source = LocalJSONSource() if config.do_cve else None
    result = asyncio.run(_execute(hosts, config, source))

    # 6. Emit results.
    if output == "json":
        typer.echo(to_json(result))
    else:
        render_report(result, _out)


async def _execute(
    hosts: list[str],
    config: ScanConfig,
    source: CVEDataSource | None,
) -> ScanResult:
    """Async orchestration: scan, then enrich open ports with banners + CVEs."""
    started = datetime.now(timezone.utc)
    host_results, scan_elapsed = await scan_hosts(hosts, config)

    if config.do_banner:
        await _enrich(host_results, config, source)

    finished = datetime.now(timezone.utc)
    ports_scanned = len(hosts) * len(config.ports)
    return ScanResult(
        targets=hosts,
        started_at=started,
        finished_at=finished,
        duration_s=round((finished - started).total_seconds(), 4),
        ports_scanned=ports_scanned,
        throughput_pps=throughput(ports_scanned, scan_elapsed),
        hosts=host_results,
        config=config,
    )


async def _enrich(
    host_results: list[HostResult],
    config: ScanConfig,
    source: CVEDataSource | None,
) -> None:
    """Grab banners for open ports and attach fingerprints + CVE matches."""
    sem = asyncio.Semaphore(config.concurrency)
    tasks = [
        _fingerprint_port(host.host, pr, sem, config, source)
        for host in host_results
        for pr in host.ports
        if pr.state is PortState.OPEN
    ]
    if tasks:
        await asyncio.gather(*tasks)


async def _fingerprint_port(host, port_result, sem, config, source) -> None:
    async with sem:
        try:
            banner = await grab_banner(host, port_result.port, config.timeout)
        except (OSError, asyncio.TimeoutError, TimeoutError):
            return
    service = fingerprint_banner(banner)
    port_result.service = service
    if service is not None and config.do_cve and source is not None:
        port_result.cves = match_cves(service, source)


if __name__ == "__main__":  # pragma: no cover
    app()
