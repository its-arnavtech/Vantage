"""Terminal (rich) and JSON rendering of scan results.

Both outputs derive from the same :class:`~vantage.models.ScanResult`, so the
JSON export and the human table can never drift apart. ``--output json`` calls
:func:`to_json`; the default table view calls :func:`render_report`.
"""

from __future__ import annotations

from rich.console import Console
from rich.table import Table
from rich.text import Text

from vantage.models import PortState, ScanResult, Severity

SEVERITY_STYLE: dict[Severity, str] = {
    Severity.CRITICAL: "bold red",
    Severity.HIGH: "red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.UNKNOWN: "dim",
}

STATE_STYLE: dict[PortState, str] = {
    PortState.OPEN: "green",
    PortState.CLOSED: "dim",
    PortState.FILTERED: "yellow",
}


def to_json(result: ScanResult) -> str:
    """Serialize the full result to indented JSON (pipeable to other tools)."""
    return result.model_dump_json(indent=2)


def severity_text(severity: Severity) -> Text:
    """A color-coded severity label."""
    return Text(severity.value.upper(), style=SEVERITY_STYLE.get(severity, "dim"))


def _service_label(port_result) -> tuple[str, str]:
    svc = port_result.service
    if svc is None:
        return "-", "-"
    product = svc.product or "-"
    version = svc.version or "-"
    return product, version


def render_report(result: ScanResult, console: Console | None = None) -> None:
    """Render the scan as rich tables with severity color-coding."""
    console = console or Console()

    for host in result.hosts:
        open_ports = host.open_ports
        table = Table(
            title=f"Host: {host.host}",
            title_style="bold",
            header_style="bold cyan",
            expand=False,
        )
        table.add_column("Port", justify="right")
        table.add_column("State")
        table.add_column("Latency", justify="right")
        table.add_column("Service")
        table.add_column("Version")
        table.add_column("CVEs", justify="right")

        for pr in open_ports:
            product, version = _service_label(pr)
            latency = f"{pr.latency_ms:.1f} ms" if pr.latency_ms is not None else "-"
            cve_count = len(pr.cves)
            top = max((c.severity for c in pr.cves), default=Severity.UNKNOWN)
            cve_cell = (
                Text(str(cve_count), style=SEVERITY_STYLE.get(top, "dim"))
                if cve_count
                else Text("0", style="dim")
            )
            table.add_row(
                str(pr.port),
                Text(pr.state.value, style=STATE_STYLE[pr.state]),
                latency,
                product,
                version,
                cve_cell,
            )

        if open_ports:
            console.print(table)
        else:
            console.print(f"[bold]Host: {host.host}[/bold] — no open ports found")

    _render_findings(result, console)
    _render_summary(result, console)


def _render_findings(result: ScanResult, console: Console) -> None:
    findings = [
        (host.host, pr.port, cve)
        for host in result.hosts
        for pr in host.ports
        for cve in pr.cves
    ]
    if not findings:
        return

    findings.sort(key=lambda t: (-t[2].severity.rank, t[0], t[1]))

    table = Table(
        title="Vulnerability findings",
        title_style="bold red",
        header_style="bold",
        expand=False,
    )
    table.add_column("Target")
    table.add_column("CVE")
    table.add_column("Severity")
    table.add_column("CVSS", justify="right")
    # Fold long tokens instead of truncating with an ellipsis (keeps output
    # readable on terminals that can't render the ellipsis glyph).
    table.add_column("Description", overflow="fold")

    for host, port, cve in findings:
        table.add_row(
            f"{host}:{port}",
            cve.cve_id,
            severity_text(cve.severity),
            f"{cve.cvss:.1f}" if cve.cvss is not None else "-",
            cve.description,
        )
    console.print(table)


def _render_summary(result: ScanResult, console: Console) -> None:
    console.print(
        f"[bold]Scanned[/bold] {result.ports_scanned} ports across "
        f"{len(result.hosts)} host(s) in {result.duration_s:.2f}s "
        f"([bold]{result.throughput_pps:.0f}[/bold] ports/s) - "
        f"[green]{result.total_open} open[/green], "
        f"[red]{result.total_cves} CVE finding(s)[/red]"
    )
