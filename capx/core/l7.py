"""Layer 7 payload analysis: DNS metadata and TLS/QUIC SNI extraction.

These helpers parse individual packet payloads (already decapsulated from
the L2/L3/L4 headers) and are invoked during streaming ingestion so the
resulting metadata can be stored and aggregated by the DuckDB engine.
"""

from __future__ import annotations

from typing import Optional

from dpkt import dns

# ---------------------------------------------------------------------------
# DNS
# ---------------------------------------------------------------------------


def parse_dns(payload: bytes) -> tuple[Optional[str], Optional[int], bool]:
    """Return ``(query_name, rcode, is_response)`` for a DNS message.

    Queries carry ``rcode=None``. Malformed or truncated payloads yield
    ``(None, None, False)``.
    """
    if len(payload) < 12:
        return None, None, False
    try:
        msg = dns.DNS(payload)
    except Exception:
        return None, None, False

    name = msg.qd[0].name if msg.qd else None
    if name is None and msg.an:
        name = msg.an[0].name
    return name, (msg.rcode if msg.qr else None), bool(msg.qr)


# ---------------------------------------------------------------------------
# TLS / QUIC server name indication
# ---------------------------------------------------------------------------


def extract_server_name(payload: bytes) -> Optional[str]:
    """Best-effort SNI extraction from TLS, DTLS, or QUIC payloads."""
    name = extract_tls_sni(payload)
    if name is None:
        from capx.core.quic import extract_quic_sni

        name = extract_quic_sni(payload)
    return name


def extract_tls_sni(payload: bytes) -> Optional[str]:
    """Parse a TLS/DTLS record stream for a ClientHello ``server_name``.

    Truncated records (a ClientHello split across TCP segments) are parsed
    from whatever bytes have arrived so far; the SNI extension is typically
    early in the extension list and is still recoverable.
    """
    try:
        if len(payload) < 5 or payload[0] != 0x16:  # handshake record
            return None
        record_len = int.from_bytes(payload[3:5], "big")
        if record_len < 4:
            return None
        available = len(payload) - 5
        handshake = payload[5 : 5 + min(record_len, available)]
        return _parse_handshake_sni(handshake)
    except Exception:
        return None


def _parse_handshake_sni(handshake: bytes) -> Optional[str]:
    """Parse a TLS handshake message for the ClientHello SNI extension."""
    if len(handshake) < 4 or handshake[0] != 0x01:  # ClientHello
        return None
    hs_len = int.from_bytes(handshake[1:4], "big")
    body = handshake[4 : 4 + hs_len]
    if len(body) < 34:
        return None

    pos = 2 + 32  # client_version + random
    if pos >= len(body):
        return None
    pos += 1 + body[pos]  # session id
    if pos + 2 > len(body):
        return None
    pos += 2 + int.from_bytes(body[pos : pos + 2], "big")  # cipher suites
    if pos >= len(body):
        return None
    pos += 1 + body[pos]  # compression methods
    if pos + 2 > len(body):
        return None
    ext_end = pos + 2 + int.from_bytes(body[pos : pos + 2], "big")
    pos += 2

    while pos + 4 <= ext_end and pos + 4 <= len(body):
        ext_type = int.from_bytes(body[pos : pos + 2], "big")
        ext_len = int.from_bytes(body[pos + 2 : pos + 4], "big")
        pos += 4
        if ext_type == 0x0000:  # server_name
            ext = body[pos : pos + ext_len]
            if len(ext) >= 5:  # list_len(2) + name_type(1) + name_len(2)
                name_len = int.from_bytes(ext[3:5], "big")
                name = ext[5 : 5 + name_len]
                return name.decode("utf-8", errors="replace") or None
        pos += ext_len
    return None


def _sni_from_stream(data: bytes) -> Optional[str]:
    """Scan decrypted handshake bytes for a ``server_name`` extension.

    A QUIC ClientHello is frequently fragmented across several Initial
    packets, so the SNI extension can appear at an arbitrary offset instead
    of at the start of the TLS handshake message.
    """
    n = len(data)
    i = 0
    while i + 9 <= n:
        if data[i] != 0x00 or data[i + 1] != 0x00:  # extension type 0x0000
            i += 1
            continue
        ext_len = int.from_bytes(data[i + 2 : i + 4], "big")
        if ext_len < 5 or i + 4 + ext_len > n:
            i += 1
            continue
        list_len = int.from_bytes(data[i + 4 : i + 6], "big")
        if data[i + 6] != 0x00:  # name_type must be host_name
            i += 1
            continue
        name_len = int.from_bytes(data[i + 7 : i + 9], "big")
        if ext_len != list_len + 2 or list_len != name_len + 3:
            i += 1
            continue
        name = data[i + 9 : i + 9 + name_len]
        if name and b"." in name and all(0x20 <= c <= 0x7E for c in name):
            return name.decode("ascii", errors="replace")
        i += 1
    return None
