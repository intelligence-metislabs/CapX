"""L2/L3/L4 protocol dissection for ``capx inspect``.

Breaks a raw captured frame into its Layer 2, Layer 3, and Layer 4
header fields so the frame can be read as structured data instead of
manually decoding the hex dump.
"""

from __future__ import annotations

from dpkt import ethernet, icmp, icmp6, ip, ip6, tcp, udp, utils


_ETHERTYPES = {
    0x0800: "IPv4",
    0x0806: "ARP",
    0x86DD: "IPv6",
    0x8100: "802.1Q VLAN",
    0x88A8: "802.1ad QinQ",
}

_IP_PROTOS = {
    ip.IP_PROTO_ICMP: "ICMP",
    ip.IP_PROTO_IGMP: "IGMP",
    ip.IP_PROTO_TCP: "TCP",
    ip.IP_PROTO_UDP: "UDP",
    ip.IP_PROTO_GRE: "GRE",
    ip.IP_PROTO_ESP: "ESP",
    ip.IP_PROTO_AH: "AH",
    ip.IP_PROTO_ICMP6: "ICMPv6",
}

_ICMP_TYPES = {
    0: "echo reply",
    3: "destination unreachable",
    5: "redirect",
    8: "echo request",
    11: "time exceeded",
    12: "parameter problem",
    13: "timestamp",
    14: "timestamp reply",
}

_ICMP6_TYPES = {
    1: "destination unreachable",
    2: "packet too big",
    3: "time exceeded",
    4: "parameter problem",
    128: "echo request",
    129: "echo reply",
    133: "router solicitation",
    134: "router advertisement",
    135: "neighbor solicitation",
    136: "neighbor advertisement",
}

_TCP_FLAG_NAMES = (
    (0x01, "FIN"),
    (0x02, "SYN"),
    (0x04, "RST"),
    (0x08, "PSH"),
    (0x10, "ACK"),
    (0x20, "URG"),
    (0x40, "ECE"),
    (0x80, "CWR"),
)


def _mac(raw: bytes) -> str:
    return ":".join(f"{b:02x}" for b in raw)


def _tcp_flags(flags: int) -> str:
    names = [name for bit, name in _TCP_FLAG_NAMES if flags & bit]
    return " ".join(names) if names else "none"


def layer_chain(data: bytes) -> tuple[str, ...]:
    """Return the L2 -> L3 -> L4 protocol chain of a frame.

    For example ``("Ethernet", "IPv4", "UDP")``. Lightweight variant of
    :func:`dissect_frame` used for aggregation (reports, hierarchy).
    """
    try:
        eth = ethernet.Ethernet(data)
    except Exception:
        try:
            if data and data[0] >> 4 == 6:
                net = ip6.IP6(data)
            else:
                net = ip.IP(data)
        except Exception:
            return ()
        chain = ["IPv6" if isinstance(net, ip6.IP6) else "IPv4"]
    else:
        chain = ["Ethernet"]
        net = eth.data
        if isinstance(net, ip.IP):
            chain.append("IPv4")
        elif isinstance(net, ip6.IP6):
            chain.append("IPv6")
        elif eth.type in _ETHERTYPES:
            chain.append(_ETHERTYPES[eth.type])
        else:
            chain.append(f"0x{eth.type:04x}")

    if isinstance(net, ip.IP):
        l4, proto = net.data, net.p
    elif isinstance(net, ip6.IP6):
        l4, proto = net.data, net.nxt
    else:
        return tuple(chain)

    if isinstance(l4, tcp.TCP):
        chain.append("TCP")
    elif isinstance(l4, udp.UDP):
        chain.append("UDP")
    elif isinstance(l4, icmp.ICMP):
        chain.append("ICMP")
    elif isinstance(l4, icmp6.ICMP6):
        chain.append("ICMPv6")
    else:
        chain.append(_IP_PROTOS.get(proto, f"proto-{proto}"))
    return tuple(chain)


def dissect_frame(data: bytes) -> list[dict[str, object]]:
    """Return an ordered list of ``{layer, title, fields}`` dictionaries.

    ``layer`` is the OSI layer number ("2", "3", "4"), ``title`` names the
    protocol (e.g. ``Ethernet``, ``IPv4``, ``TCP``), and ``fields`` is a
    list of ``(field_name, value)`` pairs. Frames that cannot be decoded
    (e.g. non-Ethernet link types) yield whatever layers could be parsed.
    """
    layers: list[dict[str, object]] = []

    try:
        eth = ethernet.Ethernet(data)
    except Exception:
        eth = None

    if eth is not None:
        fields = [
            ("Destination", _mac(eth.dst)),
            ("Source", _mac(eth.src)),
            (
                "EtherType",
                f"0x{eth.type:04x} ({_ETHERTYPES.get(eth.type, 'unknown')})",
            ),
        ]
        if getattr(eth, "vlan", None) is not None:
            fields.insert(2, ("VLAN ID", str(eth.vlan)))
        layers.append({"layer": "2", "title": "Ethernet", "fields": fields})
        net = eth.data
    else:
        try:
            if data and data[0] >> 4 == 6:
                net = ip6.IP6(data)
            else:
                net = ip.IP(data)
        except Exception:
            return layers

    if isinstance(net, ip.IP):
        flags = [name for name, flag in (("DF", net.df), ("MF", net.mf)) if flag]
        if net.offset:
            flags.append(f"off={net.off}")
        layers.append(
            {
                "layer": "3",
                "title": f"IPv{net.v}",
                "fields": [
                    ("Version", str(net.v)),
                    ("Header Length", f"{net.hl} bytes"),
                    (
                        "DSCP / ECN",
                        f"0x{net.tos:02x} (DSCP {net.tos >> 2}, ECN {net.tos & 0x03})",
                    ),
                    ("Total Length", f"{net.len} bytes"),
                    ("Identification", f"0x{net.id:04x}"),
                    ("Fragment Flags", " ".join(flags) if flags else "-"),
                    ("TTL", str(net.ttl)),
                    (
                        "Protocol",
                        f"{net.p} ({_IP_PROTOS.get(net.p, 'unknown')})",
                    ),
                    ("Header Checksum", f"0x{net.sum:04x}"),
                    ("Source", utils.inet_to_str(net.src)),
                    ("Destination", utils.inet_to_str(net.dst)),
                ],
            }
        )
        l4, proto = net.data, net.p
    elif isinstance(net, ip6.IP6):
        layers.append(
            {
                "layer": "3",
                "title": "IPv6",
                "fields": [
                    ("Version", str(net.v)),
                    ("Traffic Class", f"0x{net.fc:02x}"),
                    ("Flow Label", f"0x{net.flow:05x}"),
                    ("Payload Length", f"{net.plen} bytes"),
                    (
                        "Next Header",
                        f"{net.nxt} ({_IP_PROTOS.get(net.nxt, 'unknown')})",
                    ),
                    ("Hop Limit", str(net.hlim)),
                    ("Source", utils.inet_to_str(net.src)),
                    ("Destination", utils.inet_to_str(net.dst)),
                ],
            }
        )
        l4, proto = net.data, net.nxt
    else:
        return layers

    if isinstance(l4, tcp.TCP):
        layers.append(
            {
                "layer": "4",
                "title": "TCP",
                "fields": [
                    ("Source Port", str(l4.sport)),
                    ("Destination Port", str(l4.dport)),
                    ("Sequence", str(l4.seq)),
                    ("Acknowledgment", str(l4.ack)),
                    ("Flags", _tcp_flags(l4.flags)),
                    ("Data Offset", f"{l4.off} bytes"),
                    ("Window Size", str(l4.win)),
                    ("Checksum", f"0x{l4.sum:04x}"),
                    ("Urgent Pointer", str(l4.urp)),
                    ("Segment Length", f"{len(bytes(l4.data))} bytes"),
                ],
            }
        )
    elif isinstance(l4, udp.UDP):
        layers.append(
            {
                "layer": "4",
                "title": "UDP",
                "fields": [
                    ("Source Port", str(l4.sport)),
                    ("Destination Port", str(l4.dport)),
                    ("Length", f"{l4.ulen} bytes"),
                    ("Checksum", f"0x{l4.sum:04x}"),
                ],
            }
        )
    elif isinstance(l4, icmp.ICMP):
        layers.append(
            {
                "layer": "4",
                "title": "ICMP",
                "fields": [
                    ("Type", f"{l4.type} ({_ICMP_TYPES.get(l4.type, 'unknown')})"),
                    ("Code", str(l4.code)),
                    ("Checksum", f"0x{l4.sum:04x}"),
                ],
            }
        )
    elif isinstance(l4, icmp6.ICMP6):
        layers.append(
            {
                "layer": "4",
                "title": "ICMPv6",
                "fields": [
                    ("Type", f"{l4.type} ({_ICMP6_TYPES.get(l4.type, 'unknown')})"),
                    ("Code", str(l4.code)),
                    ("Checksum", f"0x{l4.sum:04x}"),
                ],
            }
        )
    elif proto not in (ip.IP_PROTO_TCP, ip.IP_PROTO_UDP) and proto != ip.IP_PROTO_ICMP6:
        layers.append(
            {
                "layer": "4",
                "title": f"Protocol {proto}",
                "fields": [("Payload", f"{len(bytes(l4))} bytes")],
            }
        )

    return layers
