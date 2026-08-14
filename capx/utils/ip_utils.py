"""IP address utilities."""

from __future__ import annotations

import ipaddress
import socket
from typing import Optional

from rich.text import Text


def is_private(ip: str) -> bool:
    """Return True if ``ip`` belongs to a private / non-routable range."""
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False


def is_reserved(ip: str) -> bool:
    """Return True if ``ip`` is reserved (e.g. multicast, loopback)."""
    try:
        return ipaddress.ip_address(ip).is_reserved
    except ValueError:
        return False


def is_multicast(ip: str) -> bool:
    """Return True if ``ip`` is a multicast address."""
    try:
        return ipaddress.ip_address(ip).is_multicast
    except ValueError:
        return False


def reverse_dns(ip: str, timeout: float = 1.0) -> Optional[str]:
    """Best-effort reverse DNS lookup, returning None on failure."""
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return None


def colorize_ip(ip: str) -> Text:
    """Return a Rich ``Text`` colored by address classification."""
    text = Text(ip if ip else "-")
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return text
    if addr.is_private:
        text.stylize("cyan")
    elif addr.is_multicast:
        text.stylize("yellow")
    elif addr.is_loopback:
        text.stylize("magenta")
    else:
        text.stylize("green")
    return text
