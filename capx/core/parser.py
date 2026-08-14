"""Streaming PCAP parser built on dpkt.

Reads frames sequentially from a binary stream instead of loading the
whole capture into memory, so even multi-hundred-megabyte captures can be
processed with a small constant memory footprint.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Iterator, Optional

import dpkt
import dpkt.utils

from capx.core.l7 import extract_server_name, parse_dns


@dataclass
class Packet:
    """Normalized metadata for a single captured frame."""

    index: int
    timestamp: float
    length: int
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    protocol: str = "UNKNOWN"
    raw: Optional[bytes] = None
    flags: str = ""
    dns_name: Optional[str] = None
    dns_response: bool = False
    dns_rcode: Optional[int] = None
    sni: Optional[str] = None

    @property
    def tuple(self) -> tuple:
        """Return the tuple consumed by the DuckDB ingestion batch."""
        return (
            self.index,
            self.timestamp,
            self.length,
            self.src_ip,
            self.dst_ip,
            self.src_port,
            self.dst_port,
            self.protocol,
            self.flags,
            self.dns_name,
            self.dns_response,
            self.dns_rcode,
            self.sni,
        )


_PROTOCOL_NAMES = {
    dpkt.ip.IP_PROTO_TCP: "TCP",
    dpkt.ip.IP_PROTO_UDP: "UDP",
    dpkt.ip.IP_PROTO_ICMP: "ICMP",
    dpkt.ip.IP_PROTO_ICMP6: "ICMP",
    dpkt.ip.IP_PROTO_IGMP: "IGMP",
    dpkt.ip.IP_PROTO_GRE: "GRE",
    dpkt.ip.IP_PROTO_ESP: "ESP",
    dpkt.ip.IP_PROTO_AH: "AH",
    dpkt.ip.IP_PROTO_IP6: "IPv6",
}


def _protocol_name(num: int) -> str:
    return _PROTOCOL_NAMES.get(num, str(num))


def _decode_internet(ip: dpkt.ip.IP) -> tuple[Optional[str], Optional[str], int, int, str]:
    """Extract L3/L4 fields from an IPv4/IPv6 datagram."""
    src = None
    dst = None
    src_port = 0
    dst_port = 0
    proto = "UNKNOWN"

    if isinstance(ip, dpkt.ip6.IP6):
        src = str(ip.src)
        dst = str(ip.dst)
        proto = _protocol_name(ip.nxt)
        if proto in ("TCP", "UDP"):
            try:
                src_port = ip.data.sport
                dst_port = ip.data.dport
            except Exception:
                src_port = dst_port = 0
        return src, dst, src_port, dst_port, proto

    if not isinstance(ip, dpkt.ip.IP):
        return src, dst, src_port, dst_port, proto

    src = dpkt.utils.inet_to_str(ip.src)
    dst = dpkt.utils.inet_to_str(ip.dst)
    proto = _protocol_name(ip.p)

    if ip.p in (dpkt.ip.IP_PROTO_TCP, dpkt.ip.IP_PROTO_UDP):
        try:
            src_port = ip.data.sport
            dst_port = ip.data.dport
        except Exception:
            src_port = dst_port = 0
    elif ip.p == dpkt.ip.IP_PROTO_ICMP and hasattr(ip.data, "type"):
        src_port = ip.data.type
        dst_port = 0

    return src, dst, src_port, dst_port, proto


_TCP_FLAG_BITS = (
    (0x02, "S"),
    (0x10, "A"),
    (0x01, "F"),
    (0x04, "R"),
    (0x08, "P"),
    (0x20, "U"),
)


def _tcp_flag_str(flags: int) -> str:
    """Render TCP flag bits as a compact string, e.g. ``SA`` for SYN+ACK."""
    return "".join(ch for bit, ch in _TCP_FLAG_BITS if flags & bit)


def _decode_l7(ip: dpkt.ip.IP, proto: str, sport: int, dport: int):
    """Extract per-packet L7 metadata (TCP flags, DNS, SNI)."""
    flags = ""
    dns_name = None
    dns_response = False
    dns_rcode = None
    sni = None
    try:
        l4 = ip.data
        if proto == "TCP" and isinstance(l4, dpkt.tcp.TCP):
            flags = _tcp_flag_str(l4.flags)
            if sport == 443 or dport == 443:
                sni = extract_server_name(bytes(l4.data))
        elif proto == "UDP" and isinstance(l4, dpkt.udp.UDP):
            if sport == 53 or dport == 53:
                dns_name, dns_rcode, dns_response = parse_dns(bytes(l4.data))
            elif sport == 443 or dport == 443:
                sni = extract_server_name(bytes(l4.data))
    except Exception:
        pass
    return flags, dns_name, dns_response, dns_rcode, sni


def iter_packets(path: str) -> Iterator[Packet]:
    """Yield :class:`Packet` objects by streaming over a PCAP file.

    Both the classic and pcapng container formats are supported. Frames
    that fail to decode (e.g. truncated captures) are skipped so a single
    corrupt record does not abort the whole run.
    """
    with open(path, "rb") as fh:
        header = fh.read(4)
        fh.seek(0)

        if header in (b"\x0a\x0d\x0d\x0a", b"\x0d\x0a\x0d\x0a"):
            yield from _iter_pcapng(fh)
        else:
            yield from _iter_pcap(fh)


def _iter_pcap(fh) -> Iterator[Packet]:
    global_header = fh.read(24)
    if len(global_header) < 24:
        raise ValueError("Not a valid PCAP file: missing global header")

    magic = struct.unpack("<I", global_header[:4])[0]
    if magic in (0xA1B2C3D4, 0xA1B23C4D):
        byteorder = "<"
    elif magic in (0xD4C3B2A1, 0x4D3CB2A1):
        byteorder = ">"
    else:
        raise ValueError("Not a valid PCAP file: bad magic number")

    _network = struct.unpack(byteorder + "I", global_header[20:24])[0]

    index = 0
    while True:
        record_header = fh.read(16)
        if len(record_header) < 16:
            break
        ts_sec, ts_usec, incl_len, orig_len = struct.unpack(
            byteorder + "IIII", record_header
        )
        data = fh.read(incl_len)
        if len(data) < incl_len:
            break
        timestamp = ts_sec + ts_usec / 1_000_000
        yield _decode_frame(index, timestamp, data, orig_len)
        index += 1


def _iter_pcapng(fh) -> Iterator[Packet]:
    index = 0
    linktype = None
    byteorder = "<"

    while True:
        block = fh.read(12)
        if len(block) < 12:
            break
        block_type, block_len = struct.unpack("<II", block[:8])
        if block_len < 12 or block_len > 256 * 1024 * 1024:
            break

        body = block[8:12] + fh.read(block_len - 12)
        if len(body) < block_len - 8:
            break

        if block_type == 0x0000000A:  # SHB
            if len(body) >= 8:
                byteorder_magic = struct.unpack("<I", body[:4])[0]
                if byteorder_magic == 0x1A2B3C4D:
                    byteorder = "<"
                elif byteorder_magic == 0x4D3C2B1A:
                    byteorder = ">"
        elif block_type == 0x00000001:  # IDB
            if len(body) >= 8:
                linktype = struct.unpack(byteorder + "H", body[:2])[0]
        elif block_type == 0x00000006:  # EPB
            if len(body) >= 20:
                iface, ts_high, ts_low, incl_len, orig_len = struct.unpack(
                    byteorder + "IIIII", body[:20]
                )
                timestamp = (ts_high << 32 | ts_low) / 1_000_000
                data = body[20 : 20 + incl_len]
                if len(data) < incl_len:
                    break
                yield _decode_frame(index, timestamp, data, orig_len, linktype)
                index += 1
        elif block_type == 0x00000002:  # SPB
            if len(body) >= 12:
                _, incl_len, orig_len = struct.unpack(byteorder + "III", body[:12])
                data = body[12 : 12 + incl_len]
                timestamp = 0.0
                yield _decode_frame(index, timestamp, data, orig_len, linktype)
                index += 1


def _decode_frame(
    index: int,
    timestamp: float,
    data: bytes,
    orig_len: int,
    linktype: Optional[int] = None,
) -> Packet:
    """Decode a single frame into a :class:`Packet`."""
    src = dst = None
    sport = dport = 0
    proto = "UNKNOWN"
    flags = ""
    dns_name = None
    dns_response = False
    dns_rcode = None
    sni = None

    try:
        if linktype is None:
            eth = dpkt.ethernet.Ethernet(data)
        else:
            eth = dpkt.ethernet.Ethernet(data, dloff=0, vlan=0, lb=0)
        if isinstance(eth.data, dpkt.ip.IP) or isinstance(eth.data, dpkt.ip6.IP6):
            src, dst, sport, dport, proto = _decode_internet(eth.data)
            if src:
                flags, dns_name, dns_response, dns_rcode, sni = _decode_l7(
                    eth.data, proto, sport, dport
                )
    except Exception:
        pass

    return Packet(
        index=index,
        timestamp=timestamp,
        length=orig_len,
        src_ip=src,
        dst_ip=dst,
        src_port=sport or None,
        dst_port=dport or None,
        protocol=proto,
        raw=data,
        flags=flags,
        dns_name=dns_name,
        dns_response=dns_response,
        dns_rcode=dns_rcode,
        sni=sni,
    )


def _decode_frame_linktype(data: bytes, linktype: int) -> Packet:
    """Decode a frame given an explicit pcapng interface link type."""
    if linktype == dpkt.pcap.DLT_RAW:
        try:
            if len(data) >= 1 and (data[0] >> 4) == 4:
                ip = dpkt.ip.IP(data)
            else:
                ip = dpkt.ip6.IP6(data)
        except Exception:
            ip = None
        if isinstance(ip, (dpkt.ip.IP, dpkt.ip6.IP6)):
            src, dst, sport, dport, proto = _decode_internet(ip)
            return Packet(0, 0.0, len(data), src, dst, sport or None, dport or None, proto, data)
    return Packet(0, 0.0, len(data), None, None, None, None, "UNKNOWN", data)
