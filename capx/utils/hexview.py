"""Hex / ASCII dump rendering used by ``capx inspect``."""

from __future__ import annotations

BYTES_PER_ROW = 16


def hexdump(data: bytes, base: int = 0) -> list[str]:
    """Produce a classic hexdump as a list of printable lines.

    Each line carries an offset, up to 16 hex bytes, and the ASCII
    rendering (non-printable bytes rendered as ``.``).
    """
    lines: list[str] = []
    for offset in range(0, len(data), BYTES_PER_ROW):
        chunk = data[offset : offset + BYTES_PER_ROW]
        hex_part = " ".join(f"{b:02x}" for b in chunk)
        hex_part = hex_part.ljust(BYTES_PER_ROW * 3 - 1)
        ascii_part = "".join(
            chr(b) if 32 <= b <= 126 else "." for b in chunk
        )
        addr = base + offset
        lines.append(f"{addr:08x}  {hex_part}  |{ascii_part}|")
    return lines
