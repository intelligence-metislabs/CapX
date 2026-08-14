"""``capx summary`` - capture statistics, L4/L7 analysis, and threat score."""

from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor, as_completed

from rich.console import Console
from rich.panel import Panel
from rich.progress import BarColumn, Progress, TaskProgressColumn
from rich.table import Table
from rich.text import Text

from capx.cli import ingest
from capx.core.db import DuckDBEngine
from capx.core.dns import build_ip_domain_map
from capx.core.parser import iter_packets
from capx.core.scanner import (
    detect_cleartext_creds,
    detect_dns_tunneling,
    detect_port_scan,
    detect_risky_ports,
    detect_tcp_flood,
)
from capx.utils.formatting import human_duration, human_size
from capx.utils.ip_utils import reverse_dns

console = Console()

_WELL_KNOWN_SERVICES = {
    20: "FTP-Data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
    53: "DNS", 67: "DHCP", 68: "DHCP", 80: "HTTP", 110: "POP3",
    123: "NTP", 143: "IMAP", 389: "LDAP", 443: "HTTPS/TLS", 465: "SMTPS",
    853: "DoT", 993: "IMAPS", 995: "POP3S", 3389: "RDP", 8080: "HTTP-Alt",
}


def _service_label(proto: str, port: int) -> str:
    if port == 443:
        return "QUIC" if proto == "UDP" else "HTTPS/TLS"
    if port == 53:
        return "DNS"
    return _WELL_KNOWN_SERVICES.get(port, "")


def _iter_filtered(path: str, port: int | None, ip: str | None):
    for pkt in iter_packets(path):
        if port is not None and not (pkt.src_port == port or pkt.dst_port == port):
            continue
        if ip is not None and not (pkt.src_ip == ip or pkt.dst_ip == ip):
            continue
        yield pkt


def _resolve_hosts(ips: list[str], timeout: float = 1.0) -> dict[str, str]:
    """Best-effort concurrent reverse DNS for ``ips``."""
    unique = {ip for ip in ips if isinstance(ip, str)}
    if not unique:
        return {}
    results: dict[str, str] = {}
    with ThreadPoolExecutor(max_workers=min(16, len(unique))) as pool:
        futures = {pool.submit(reverse_dns, ip, timeout): ip for ip in unique}
        for future in as_completed(futures):
            results[futures[future]] = future.result() or "-"
    return results


def _hostnames(
    ips: list[str], dns_map: dict[str, str], sni_map: dict[str, str]
) -> dict[str, str]:
    """Annotate ``ips`` with domains seen in DNS/SNI, else reverse DNS."""
    names = {}
    for ip in {i for i in ips if isinstance(i, str)}:
        if ip in dns_map:
            names[ip] = dns_map[ip]
        elif ip in sni_map:
            names[ip] = sni_map[ip]
    fallback = {ip for ip in set(ips) if ip not in names}
    if fallback:
        names.update(_resolve_hosts(sorted(fallback)))
    return names


def _threat_findings(packets) -> list:
    packets = list(packets)
    findings = []
    for detector in (
        detect_port_scan,
        detect_dns_tunneling,
        detect_cleartext_creds,
        detect_risky_ports,
        detect_tcp_flood,
    ):
        for finding in detector(packets):
            findings.append(finding)
    return findings


_SEVERITY_WEIGHT = {"high": 3, "medium": 2, "low": 1}
_RISK_STYLE = {"HIGH": "bold red", "MEDIUM": "yellow", "LOW": "cyan", "NONE": "green"}


def _render_timeline(engine: DuckDBEngine) -> Table:
    series = engine.time_series("5s")
    table = Table(title="Traffic Timeline (5s buckets)")
    table.add_column("Time", style="dim", no_wrap=True)
    table.add_column("Packets", justify="right")
    table.add_column("Activity", style="green")
    table.add_column("Bytes", justify="right")
    if not series:
        table.add_row("-", "-", "no timed data", "-")
        return table
    max_packets = max(r["packets"] for r in series) or 1
    bar_width = 40
    for r in series:
        filled = round(r["packets"] / max_packets * bar_width)
        bar = "█" * filled + "░" * (bar_width - filled)
        stamp = time.strftime("%H:%M:%S", time.localtime(r["bin"]))
        table.add_row(stamp, f"{r['packets']:,}", bar, human_size(r["total_bytes"]))
    return table


def summary(path: str, top: int = 10, port: int | None = None, ip: str | None = None) -> None:
    """Display summary statistics, top talkers, and protocol distribution."""
    console.print(
        Panel.fit(
            Text(f"CapX Summary  ·  {path}", style="bold white"),
            border_style="blue",
        )
    )

    engine = DuckDBEngine()
    filtered = _iter_filtered(path, port, ip)

    with Progress(
        BarColumn(bar_width=40),
        TaskProgressColumn(),
        console=console,
        transient=True,
    ) as progress:
        task = progress.add_task("[cyan]Parsing packets...", total=None)
        ingest(filtered, engine, progress, task_id=task)
        progress.stop_task(task)

    stats = engine.summary()
    duration = (stats["last_ts"] or 0.0) - (stats["first_ts"] or 0.0)

    overview = Table(show_header=False, box=None, padding=(0, 2))
    overview.add_column(style="bold cyan")
    overview.add_column()
    overview.add_row("Total packets", f"{stats['total_packets']:,}")
    overview.add_row("Total bytes", human_size(stats["total_bytes"] or 0))
    overview.add_row("Capture duration", human_duration(duration))
    overview.add_row("Unique sources", f"{stats['unique_src'] or 0:,}")
    overview.add_row("Unique destinations", f"{stats['unique_dst'] or 0:,}")
    if port is not None:
        overview.add_row("Filter", f"port {port}")
    if ip is not None:
        overview.add_row("Filter", ip)
    console.print(overview)

    ports = engine.top_ports(top=top)
    ports_table = Table(title=f"Top {top} Ports / Services")
    ports_table.add_column("Port", justify="right", style="yellow")
    ports_table.add_column("Proto", style="cyan")
    ports_table.add_column("Service", style="bold")
    ports_table.add_column("Packets", justify="right")
    ports_table.add_column("Bytes", justify="right")
    ports_table.add_column("SNI seen", justify="right")
    for row in ports:
        ports_table.add_row(
            str(row["port"]),
            row["proto"],
            _service_label(row["proto"], row["port"]),
            f"{row['packets']:,}",
            human_size(row["total_bytes"]),
            f"{row['sni_seen'] or 0:,}",
        )
    console.print(ports_table)

    proto = Table(title="Protocol Distribution")
    proto.add_column("Protocol", style="yellow")
    proto.add_column("Packets", justify="right")
    proto.add_column("Bytes", justify="right")
    for row in engine.protocol_distribution():
        proto.add_row(row["protocol"], f"{row['packets']:,}", human_size(row["total_bytes"]))
    console.print()
    console.print(proto)

    talkers = engine.top_talkers(top=top)
    vol = engine.top_talkers(top=top, by_volume=True)
    sni_map = {r["ip"]: r["sni"] for r in engine.sni_hosts()}

    with Progress(
        BarColumn(bar_width=40),
        TaskProgressColumn(),
        console=console,
        transient=True,
    ) as progress:
        task = progress.add_task("[cyan]Parsing DNS answers...", total=None)
        dns_map = build_ip_domain_map(iter_packets(path))
        progress.stop_task(task)
    hosts = _hostnames([r["src_ip"] for r in talkers + vol], dns_map, sni_map)

    talkers_table = Table(title=f"Top {top} Talkers (by packets)")
    talkers_table.add_column("#", style="dim", no_wrap=True)
    talkers_table.add_column("Source IP", style="green")
    talkers_table.add_column("Hostname", style="cyan")
    talkers_table.add_column("Packets", justify="right")
    for i, row in enumerate(talkers, start=1):
        talkers_table.add_row(
            str(i), row["src_ip"], hosts.get(row["src_ip"], "-"), f"{row['packets']:,}"
        )

    vol_table = Table(title=f"Top {top} Talkers (by volume)")
    vol_table.add_column("#", style="dim", no_wrap=True)
    vol_table.add_column("Source IP", style="green")
    vol_table.add_column("Hostname", style="cyan")
    vol_table.add_column("Bytes", justify="right")
    for i, row in enumerate(vol, start=1):
        vol_table.add_row(
            str(i), row["src_ip"], hosts.get(row["src_ip"], "-"), human_size(row["total_bytes"])
        )
    console.print()
    console.print(talkers_table)
    console.print()
    console.print(vol_table)

    dns_rows = engine.dns_breakdown(top=top)
    dns_table = Table(title="DNS Resolution Breakdown")
    dns_table.add_column("Domain", style="cyan")
    dns_table.add_column("Queries", justify="right")
    dns_table.add_column("OK", justify="right", style="green")
    dns_table.add_column("Failed", justify="right", style="red")
    for row in dns_rows:
        dns_table.add_row(
            row["name"],
            f"{row['queries']:,}",
            f"{row['ok_responses']:,}",
            f"{row['failed_responses']:,}",
        )
    if not dns_rows:
        dns_table.add_row("[dim]No DNS traffic captured[/dim]", "-", "-", "-")
    console.print()
    console.print(dns_table)

    health = engine.tcp_health()
    flags = engine.tcp_flags()
    health_table = Table(title="TCP Flags & Connection Health")
    health_table.add_column("Metric", style="bold cyan")
    health_table.add_column("Count", justify="right")
    for label, key in (
        ("SYN", "syn"), ("ACK", "ack"), ("FIN", "fin"),
        ("RST", "rst"), ("PUSH", "push"),
    ):
        health_table.add_row(label, f"{health.get(key) or 0:,}")
    console.print()
    console.print(health_table)

    flags_table = Table(title="TCP Flag Combinations")
    flags_table.add_column("Flags", style="yellow")
    flags_table.add_column("Packets", justify="right")
    flags_table.add_column("Bytes", justify="right")
    for row in flags:
        flags_table.add_row(row["flags"] or "-", f"{row['packets']:,}", human_size(row["total_bytes"]))
    console.print()
    console.print(flags_table)

    console.print()
    console.print(_render_timeline(engine))

    findings = _threat_findings(_iter_filtered(path, port, ip))
    score = sum(_SEVERITY_WEIGHT.get(f.severity, 0) for f in findings)
    risk = "HIGH" if score >= 8 else "MEDIUM" if score >= 4 else "LOW" if score >= 1 else "NONE"
    risk_table = Table(title=f"Threat Alerts & Risk Score  ({score} pts / {risk})")
    risk_table.add_column("Severity", style="bold")
    risk_table.add_column("Finding", style="bold")
    risk_table.add_column("Detail", style="dim")
    if not findings:
        risk_table.add_row("", "[green]No suspicious activity detected.[/green]", "")
    else:
        for f in findings:
            risk_table.add_row(
                f.severity.upper(),
                f"[{_RISK_STYLE.get(f.severity.upper(), 'white')}]{f.summary}[/]",
                f.detail or "",
            )
    console.print()
    console.print(risk_table)

    engine.close()
