"""CapX CLI command handlers."""

from __future__ import annotations

from typing import Optional

from rich.console import Console

from capx.core.db import DuckDBEngine
from capx.core.parser import iter_packets

_console = Console(stderr=True)


def ingest(source, engine: DuckDBEngine, progress=None, task_id=None) -> int:
    """Stream a capture file (or pre-filtered packet iterator) into the engine.

    Returns the number of frames ingested. Invalid or missing files are
    reported as a friendly one-line error instead of a Python traceback.
    """
    packets = iter_packets(source) if isinstance(source, str) else source
    try:
        return engine.ingest_streaming(packets, progress, task_id)
    except (ValueError, OSError) as exc:
        _console.print(f"[bold red]Error:[/bold red] {exc}")
        raise SystemExit(1) from exc


def open_engine(path: str, progress=None, task_id=None) -> tuple[DuckDBEngine, int]:
    """Create an engine and stream-parse ``path`` into it."""
    engine = DuckDBEngine()
    count = ingest(path, engine, progress, task_id)
    return engine, count
