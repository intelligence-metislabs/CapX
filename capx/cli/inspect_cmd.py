"""``capx inspect`` - frame-level protocol dissector and Hex/ASCII viewer."""

from __future__ import annotations

from rich.console import Console, Group
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from capx.core.parser import iter_packets
from capx.utils.dissect import dissect_frame
from capx.utils.formatting import format_timestamp
from capx.utils.hexview import hexdump

console = Console(width=100)

_LAYER_STYLES = {"2": "cyan", "3": "yellow", "4": "magenta"}


def _layer_table(layer: dict) -> Table:
    fields = Table(show_header=False, box=None, padding=(0, 1))
    fields.add_column(style="bold", width=18)
    fields.add_column()
    for name, value in layer["fields"]:
        fields.add_row(name, str(value))
    table = Table(show_header=False, box=None, padding=(0, 0))
    table.add_column()
    table.add_row(fields)
    return table


def _dissection_panel(layers: list[dict]) -> Panel:
    group = Group()
    for layer in layers:
        label = Text()
        label.append(
            f"Layer {layer['layer']} · {layer['title']}",
            style=f"bold {_LAYER_STYLES.get(layer['layer'], 'green')}",
        )
        label.append(f"  ({len(layer['fields'])} field(s))", style="dim")
        group.renderables.append(Text(""))
        group.renderables.append(label)
        group.renderables.append(_layer_table(layer))
    return Panel(group, title="[bold]Protocol Dissection[/bold]", border_style="green")


def inspect(path: str, frame_id: int, tz: str = "local") -> None:
    """Render a single frame as a structured dissection and Hex/ASCII dump."""
    if tz not in ("local", "utc"):
        console.print(f"[bold red]Invalid timezone '{tz}' - choose 'local' or 'utc'.[/bold red]")
        raise SystemExit(2)

    target = None
    for pkt in iter_packets(path):
        if pkt.index == frame_id:
            target = pkt
            break
        if pkt.index > frame_id:
            break

    if target is None:
        console.print(f"[bold red]Frame #{frame_id} not found in {path}.[/bold red]")
        raise SystemExit(1)

    timezone_label = "UTC" if tz == "utc" else "local"
    alternate_tz = "utc" if tz == "local" else "local"
    alternate_label = "UTC" if tz == "local" else "local"

    meta = Table(show_header=False, box=None, padding=(0, 1))
    meta.add_column(style="bold cyan")
    meta.add_column()
    meta.add_row("Frame", str(target.index))
    meta.add_row(
        f"Timestamp ({timezone_label})",
        format_timestamp(target.timestamp, tz),
    )
    meta.add_row(
        f"Time ({alternate_label})",
        f"[dim]{format_timestamp(target.timestamp, alternate_tz)}[/dim]",
    )
    meta.add_row("Epoch", f"[dim]{target.timestamp:.6f}[/dim]")
    meta.add_row("Length (wire)", f"{target.length} bytes")
    meta.add_row("Source", f"{target.src_ip}:{target.src_port}" if target.src_port else str(target.src_ip))
    meta.add_row("Destination", f"{target.dst_ip}:{target.dst_port}" if target.dst_port else str(target.dst_ip))
    meta.add_row("Protocol", target.protocol)

    header = Text()
    header.append("        ")
    for i in range(16):
        header.append(f"{i:02x} ", style="dim")
    header.append(" ASCII")
    hex_lines = "\n".join(hexdump(target.raw or b""))
    body = Group(
        header,
        Text(hex_lines, style="bright_green"),
    )

    console.print(Panel(meta, title=f"Frame #{frame_id}", border_style="blue"))
    console.print(_dissection_panel(dissect_frame(target.raw or b"")))
    console.print(
        Panel(
            body,
            title="[bold]Hex / ASCII dump[/bold]",
            subtitle=f"{len(target.raw or b'')} bytes",
            border_style="yellow",
        )
    )
