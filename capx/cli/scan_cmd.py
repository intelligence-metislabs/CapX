"""``capx scan`` - run security & anomaly detectors."""

from __future__ import annotations

import time

from rich.console import Console
from rich.progress import BarColumn, Progress, TaskProgressColumn
from rich.table import Table

from capx.core.parser import iter_packets
from capx.core.scanner import (
    detect_cleartext_creds,
    detect_dns_tunneling,
    detect_port_scan,
    detect_risky_ports,
    detect_tcp_flood,
)

console = Console()

SEVERITY_STYLE = {
    "low": "dim",
    "medium": "yellow",
    "high": "bold red",
}

DETECTORS = {
    "port-scan": ("Port Scan Detection", [("scan", detect_port_scan)]),
    "dns-tunnel": ("DNS Tunneling Detection", [("dns-tunnel", detect_dns_tunneling)]),
    "cleartext-creds": (
        "Cleartext Credential Detection",
        [("cleartext", detect_cleartext_creds)],
    ),
    "risky-ports": ("Risky Port Detection", [("risky-port", detect_risky_ports)]),
    "tcp-flood": ("TCP Flood Detection", [("tcp-flood", detect_tcp_flood)]),
}

_DEFAULT_TYPES = ("port-scan", "dns-tunnel", "cleartext-creds", "risky-ports", "tcp-flood")


def _scan(path: str, detectors: list[tuple[str, callable]]) -> list:
    findings = []
    started = time.monotonic()

    with Progress(
        BarColumn(bar_width=40),
        TaskProgressColumn(),
        console=console,
        transient=True,
    ) as progress:
        task = progress.add_task("[cyan]Scanning packets...", total=None)
        for name, detector in detectors:
            for finding in detector(iter_packets(path)):
                findings.append((name, finding))
        progress.stop_task(task)

    elapsed = time.monotonic() - started
    return findings, elapsed


def scan(path: str, scan_type: str = "all") -> None:
    """Run one of the built-in security scans.

    Supported ``scan_type`` values: ``all``, ``port-scan``, ``dns-tunnel``,
    ``cleartext-creds``, ``risky-ports``, ``tcp-flood``.
    """
    try:
        if scan_type == "all":
            detectors = [d for name in _DEFAULT_TYPES for d in DETECTORS[name][1]]
            title = "Security Scan"
        elif scan_type in DETECTORS:
            title, detectors = DETECTORS[scan_type]
        else:
            console.print(
                f"[bold red]Unknown scan type '{scan_type}'. Choose from "
                f"{', '.join(('all', *_DEFAULT_TYPES))}.[/bold red]"
            )
            raise SystemExit(1)

        findings, elapsed = _scan(path, detectors)
    except (ValueError, OSError) as exc:
        console.print(f"[bold red]Error:[/bold red] {exc}")
        raise SystemExit(1) from exc

    table = Table(title=f"{title} - {len(findings)} finding(s) in {elapsed:.2f}s")
    table.add_column("Type", style="cyan")
    table.add_column("Severity", style="bold")
    table.add_column("Summary")
    table.add_column("Detail", style="dim")

    if not findings:
        table.add_row("", "", "[green]No suspicious activity detected.[/green]", "")
    else:
        for _, finding in findings:
            table.add_row(
                finding.kind,
                finding.severity.upper(),
                f"[{SEVERITY_STYLE.get(finding.severity, 'white')}]{finding.summary}[/]",
                finding.detail or "",
            )

    console.print(table)
