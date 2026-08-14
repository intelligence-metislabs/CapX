"""``capx export`` - export analysis results to JSON, HTML, or CSV."""

from __future__ import annotations

import csv
import json
import time
from collections import Counter
from pathlib import Path

from rich.console import Console
from rich.progress import BarColumn, Progress, TaskProgressColumn

from capx.cli import ingest
from capx.core.db import DuckDBEngine
from capx.core.parser import iter_packets
from capx.utils.dissect import layer_chain
from capx.utils.formatting import format_timestamp

console = Console()


def _chain_collector(path: str, store: dict) -> object:
    """Yield packets while building the L2/L3/L4 protocol hierarchy.

    The per-frame chain is stored (in frame order) so the CSV writer can
    attach it to each row without a second parse.
    """
    for pkt in iter_packets(path):
        chain = layer_chain(pkt.raw) if pkt.raw else ()
        store["hierarchy"][chain] += 1
        store["chains"].append(chain)
        yield pkt


def export(path: str, output: str = "report", fmt: str = "json", tz: str = "local") -> None:
    """Export summary analytics to a JSON, HTML, or CSV report."""
    if tz not in ("local", "utc"):
        console.print(f"[bold red]Invalid timezone '{tz}' - choose 'local' or 'utc'.[/bold red]")
        raise SystemExit(2)

    engine = DuckDBEngine()
    store = {"hierarchy": Counter(), "chains": []}

    with Progress(
        BarColumn(bar_width=40),
        TaskProgressColumn(),
        console=console,
        transient=True,
    ) as progress:
        task = progress.add_task("[cyan]Parsing packets...", total=None)
        ingest(_chain_collector(path, store), engine, progress, task_id=task)
        progress.stop_task(task)

    summary = engine.summary()
    hierarchy = [
        {"chain": " → ".join(chain) if chain else "undecoded", "packets": count}
        for chain, count in store["hierarchy"].most_common()
    ]

    data = {
        "source": str(path),
        "generated_at": format_timestamp(time.time(), tz),
        "timezone": tz,
        "summary": {
            **summary,
            "first_time": format_timestamp(summary.get("first_ts"), tz),
            "last_time": format_timestamp(summary.get("last_ts"), tz),
        },
        "protocol_hierarchy": hierarchy,
        "top_talkers": engine.top_talkers(top=10),
        "top_talkers_by_volume": engine.top_talkers(top=10, by_volume=True),
        "top_connections": engine.top_connections(top=10),
        "top_ports": engine.top_ports(top=10),
        "protocol_distribution": engine.protocol_distribution(),
        "dns_breakdown": engine.dns_breakdown(top=10),
        "tcp_flags": engine.tcp_flags(),
        "time_series": engine.time_series("5s"),
    }

    if fmt == "json":
        out_path = Path(output).with_suffix(".json")
        out_path.write_text(json.dumps(data, indent=2))
    elif fmt == "html":
        out_path = Path(output).with_suffix(".html")
        out_path.write_text(_render_html(data))
    elif fmt == "csv":
        out_path = Path(output).with_suffix(".csv")
        _write_csv(out_path, engine, store["chains"], tz)
    else:
        console.print("[bold red]Format must be 'json', 'html', or 'csv'.[/bold red]")
        engine.close()
        raise SystemExit(1)

    console.print(f"[green]Report written to {out_path}[/green]")
    engine.close()


def _write_csv(out_path: Path, engine: DuckDBEngine, chains: list, tz: str) -> None:
    """Write the full packet table to a CSV file for external analysis."""
    rows = engine.query(
        """
        SELECT frame_index, timestamp, src_ip, src_port, dst_ip, dst_port,
               protocol, flags, dns_name, dns_response, dns_rcode, sni, length
        FROM packets
        ORDER BY frame_index
        """
    )
    with out_path.open("w", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(
            [
                "frame_index", "timestamp", "time", "layer_chain", "src_ip",
                "src_port", "dst_ip", "dst_port", "protocol", "flags",
                "dns_name", "dns_response", "dns_rcode", "sni", "length",
            ]
        )
        for (row, chain) in zip(rows, chains):
            frame_index, ts = row[0], row[1]
            writer.writerow(
                [
                    frame_index,
                    f"{ts:.6f}",
                    format_timestamp(ts, tz),
                    " → ".join(chain) if chain else "",
                    *row[2:],
                ]
            )


def _render_html(data: dict) -> str:
    summary = data["summary"]

    def table(headers: list[str], rows: list[dict], keys: list[str]) -> str:
        header = "".join(f"<th>{h}</th>" for h in headers)
        body = "".join(
            "<tr>" + "".join(f"<td>{row[k]}</td>" for k in keys) + "</tr>"
            for row in rows
        )
        return f"<table><thead><tr>{header}</tr></thead><tbody>{body}</tbody></table>"

    talkers = table(["Source IP", "Packets"], data["top_talkers"], ["src_ip", "packets"])
    volume = table(
        ["Source IP", "Bytes"],
        data["top_talkers_by_volume"],
        ["src_ip", "total_bytes"],
    )
    conns = table(
        ["Source", "Sport", "Dest", "Dport", "Proto", "Packets", "Bytes"],
        data["top_connections"],
        ["src_ip", "src_port", "dst_ip", "dst_port", "protocol", "packets", "total_bytes"],
    )
    protos = table(
        ["Protocol", "Packets", "Bytes"],
        data["protocol_distribution"],
        ["protocol", "packets", "total_bytes"],
    )
    hierarchy = table(
        ["L2 → L3 → L4", "Packets"],
        data["protocol_hierarchy"],
        ["chain", "packets"],
    )
    ports = table(
        ["Proto", "Port", "Packets", "Bytes", "SNI seen"],
        data["top_ports"],
        ["proto", "port", "packets", "total_bytes", "sni_seen"],
    )
    dns_rows = table(
        ["Domain", "Queries", "OK", "Failed"],
        data["dns_breakdown"],
        ["name", "queries", "ok_responses", "failed_responses"],
    )
    tcp_rows = table(
        ["Flags", "Packets", "Bytes"],
        data["tcp_flags"],
        ["flags", "packets", "total_bytes"],
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>CapX Report - {data['source']}</title>
<style>
  body {{ font-family: -apple-system, 'Segoe UI', Roboto, sans-serif;
         margin: 2rem auto; max-width: 960px; color: #222; }}
  h1 {{ border-bottom: 2px solid #2563eb; padding-bottom: .3rem; }}
  h2 {{ margin-top: 2rem; color: #1e40af; }}
  table {{ border-collapse: collapse; width: 100%; margin-top: .5rem; }}
  th, td {{ border: 1px solid #d1d5db; padding: .4rem .6rem; text-align: left; }}
  th {{ background: #eff6ff; }}
  tr:nth-child(even) td {{ background: #f9fafb; }}
  .meta {{ color: #6b7280; font-size: .9rem; }}
</style>
</head>
<body>
  <h1>CapX Report</h1>
  <p class="meta">Source: {data['source']} · Generated: {data['generated_at']} ({data['timezone']})</p>
  <h2>Summary</h2>
  {table(["Metric", "Value"], [dict(zip(("Metric", "Value"), (h, v))) for h, v in (
      ("Total packets", f"{summary.get('total_packets', 0):,}"),
      ("Total bytes", f"{summary.get('total_bytes', 0):,}"),
      ("Duration", f"{summary.get('last_ts', 0) - summary.get('first_ts', 0):.1f}s"),
      ("Start", summary.get('first_time', "-")),
      ("End", summary.get('last_time', "-")),
  )], ["Metric", "Value"])}
  <h2>Protocol Dissection (L2/L3/L4)</h2>
  {hierarchy}
  <h2>Top Ports / Services</h2>
  {ports}
  <h2>Top Talkers (packets)</h2>
  {talkers}
  <h2>Top Talkers (volume)</h2>
  {volume}
  <h2>Top Connections</h2>
  {conns}
  <h2>Protocol Distribution</h2>
  {protos}
  <h2>DNS Resolution Breakdown</h2>
  {dns_rows}
  <h2>TCP Flags</h2>
  {tcp_rows}
</body>
</html>
"""
