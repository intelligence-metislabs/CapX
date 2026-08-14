"""CapX CLI entrypoint (Typer)."""

from __future__ import annotations

from typing import Optional

import typer

from capx import __version__
from capx.cli import export_cmd as _export
from capx.cli import filter_cmd as _filter
from capx.cli import inspect_cmd as _inspect
from capx.cli import scan_cmd as _scan
from capx.cli import summary_cmd as _summary

app = typer.Typer(
    name="capx",
    help="Fast, lightweight CLI packet capture analyzer.",
    add_completion=False,
    no_args_is_help=True,
)


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"capx {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: bool = typer.Option(
        None,
        "--version",
        "-v",
        callback=_version_callback,
        is_eager=True,
        help="Show the version and exit.",
    ),
) -> None:
    """CapX - deep packet inspection from your terminal."""


@app.command("summary")
def summary_cmd(
    pcap_file: str = typer.Argument(..., help="Path to a .pcap or .pcapng file."),
    top: int = typer.Option(10, help="Number of top talkers to display."),
    port: Optional[int] = typer.Option(None, "--port", help="Only analyze traffic on this port."),
    ip: Optional[str] = typer.Option(None, "--ip", help="Only analyze traffic for this IP."),
) -> None:
    """Display summary statistics, L4/L7 analysis, and threat score."""
    _summary.summary(pcap_file, top=top, port=port, ip=ip)


@app.command("filter")
def filter_cmd(
    pcap_file: str = typer.Argument(..., help="Path to a .pcap or .pcapng file."),
    src_ip: Optional[str] = typer.Option(None, "--src", help="Filter by source IP."),
    dst_ip: Optional[str] = typer.Option(None, "--dst", help="Filter by destination IP."),
    port: Optional[int] = typer.Option(None, "--port", help="Filter by source/destination port."),
    protocol: Optional[str] = typer.Option(None, "--proto", help="Filter by protocol (TCP/UDP/ICMP...)."),
    limit: int = typer.Option(100, help="Maximum number of frames to show."),
) -> None:
    """Filter traffic by IP, port, or protocol."""
    _filter.filter_(
        pcap_file,
        src_ip=src_ip,
        dst_ip=dst_ip,
        port=port,
        protocol=protocol,
        limit=limit,
    )


@app.command("inspect")
def inspect_cmd(
    pcap_file: str = typer.Argument(..., help="Path to a .pcap or .pcapng file."),
    frame_id: int = typer.Argument(..., help="Frame index to inspect (e.g. the first column of `capx filter`)."),
    tz: str = typer.Option(
        "local",
        "--tz",
        help="Timestamp timezone: local or utc.",
    ),
) -> None:
    """Inspect a single frame as a protocol dissection and Hex/ASCII dump."""
    _inspect.inspect(pcap_file, frame_id, tz)


@app.command("scan")
def scan_cmd(
    pcap_file: str = typer.Argument(..., help="Path to a .pcap or .pcapng file."),
    scan_type: str = typer.Option(
        "all",
        "--type",
        help="Scan type: all, port-scan, dns-tunnel, cleartext-creds, risky-ports, tcp-flood.",
    ),
) -> None:
    """Run security and anomaly scans."""
    _scan.scan(pcap_file, scan_type)


@app.command("export")
def export_cmd(
    pcap_file: str = typer.Argument(..., help="Path to a .pcap or .pcapng file."),
    output: str = typer.Option("report", "--output", "-o", help="Output file path (without extension)."),
    fmt: str = typer.Option("json", "--format", "-f", help="Output format: json, html, or csv."),
    tz: str = typer.Option(
        "local",
        "--tz",
        help="Timestamp timezone: local or utc.",
    ),
) -> None:
    """Export analysis results to JSON, HTML, or CSV."""
    _export.export(pcap_file, output=output, fmt=fmt, tz=tz)


if __name__ == "__main__":
    app()
