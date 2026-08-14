"""``capx filter`` - filter traffic by IP, port, or protocol."""

from __future__ import annotations

from rich.console import Console
from rich.progress import BarColumn, Progress, TaskProgressColumn
from rich.table import Table

from capx.cli import ingest
from capx.core.db import DuckDBEngine

console = Console()


def filter_(
    path: str,
    src_ip: str | None = None,
    dst_ip: str | None = None,
    port: int | None = None,
    protocol: str | None = None,
    limit: int = 100,
) -> None:
    """Filter traffic by source/destination IP, port, or protocol."""
    engine = DuckDBEngine()

    with Progress(
        BarColumn(bar_width=40),
        TaskProgressColumn(),
        console=console,
        transient=True,
    ) as progress:
        task = progress.add_task("[cyan]Parsing packets...", total=None)
        ingest(path, engine, progress, task_id=task)
        progress.stop_task(task)

    rows = engine.filter(
        src_ip=src_ip, dst_ip=dst_ip, port=port, protocol=protocol, limit=limit
    )

    table = Table(title=f"Matching frames ({len(rows)} shown)")
    table.add_column("Frame", style="dim")
    table.add_column("Time", no_wrap=True)
    table.add_column("Source", style="green")
    table.add_column("Src Port", justify="right")
    table.add_column("Dest", style="magenta")
    table.add_column("Dst Port", justify="right")
    table.add_column("Proto", style="yellow")
    table.add_column("Length", justify="right")
    for row in rows:
        table.add_row(
            str(row["frame_index"]),
            f"{row['timestamp']:.3f}",
            row["src_ip"] or "-",
            str(row["src_port"] or "-"),
            row["dst_ip"] or "-",
            str(row["dst_port"] or "-"),
            row["protocol"],
            str(row["length"]),
        )

    console.print(table)
    console.print(f"[dim]Filtered query returned {len(rows)} frames.[/dim]")
    engine.close()
