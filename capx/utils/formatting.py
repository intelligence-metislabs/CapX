"""Byte-size and duration humanization helpers."""

from __future__ import annotations

import time


def human_size(num: float) -> str:
    """Render a byte count as a human-friendly string."""
    value = float(num)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if value < 1024.0 or unit == "TiB":
            if unit == "B":
                return f"{int(value)} {unit}"
            return f"{value:.2f} {unit}"
        value /= 1024.0
    return f"{value:.2f} TiB"


def human_duration(seconds: float) -> str:
    """Render a number of seconds as a human-friendly duration."""
    if seconds < 0:
        return "-"
    if seconds < 1:
        return f"{seconds * 1000:.0f} ms"
    if seconds < 60:
        return f"{seconds:.1f} s"
    minutes, sec = divmod(int(seconds), 60)
    hours, minutes = divmod(minutes, 60)
    days, hours = divmod(hours, 24)
    if days:
        return f"{days}d {hours}h {minutes}m"
    if hours:
        return f"{hours}h {minutes}m {sec}s"
    return f"{minutes}m {sec}s"


def human_timestamp(ts: float) -> str:
    """Render a Unix timestamp as a local clock time with milliseconds."""
    if not ts:
        return "-"
    millis = int(round((ts % 1) * 1000))
    return f"{time.strftime('%H:%M:%S', time.localtime(ts))}.{millis:03d}"


def format_timestamp(ts: float, tz: str = "local") -> str:
    """Render a Unix epoch as a full clock time in ``local`` or ``utc``.

    The returned string is date- and time-qualified so frames from long
    captures can be told apart at a glance.
    """
    if not ts:
        return "-"
    millis = int(round((ts % 1) * 1000))
    target = time.gmtime(ts) if tz == "utc" else time.localtime(ts)
    return f"{time.strftime('%Y-%m-%d %H:%M:%S', target)}.{millis:03d}"
