"""DNS response parsing.

Builds an ``IP -> domain`` mapping from the DNS traffic captured inside a
pcap, so summaries can show the actual sites the host talked to (e.g.
``youtube.com``) instead of opaque PTR hostnames like ``1e100.net``.
"""

from __future__ import annotations

from typing import Iterator

import dpkt
import dpkt.utils
from dpkt import dns

from capx.core.parser import Packet

_TYPE_TO_IP = (dns.DNS_A, dns.DNS_AAAA)


def build_ip_domain_map(packets: Iterator[Packet]) -> dict[str, str]:
    """Return ``{resolved_ip: queried_domain}`` collected from DNS replies.

    Only A/AAAA answers are considered. When a query resolves to multiple
    addresses the first domain observed for an IP wins.
    """
    ip_to_domain: dict[str, str] = {}

    for pkt in packets:
        if pkt.protocol != "UDP" or not (pkt.dst_port == 53 or pkt.src_port == 53):
            continue
        try:
            eth = dpkt.ethernet.Ethernet(pkt.raw)
            if not isinstance(eth.data, (dpkt.ip.IP, dpkt.ip6.IP6)):
                continue
            if not isinstance(eth.data.data, dpkt.udp.UDP):
                continue
            msg = dns.DNS(eth.data.data.data)
        except Exception:
            continue

        if msg.qr != dns.DNS_R or not msg.an:
            continue
        qname = msg.qd[0].name if msg.qd else None
        if not qname:
            continue

        for rec in msg.an:
            if rec.type not in _TYPE_TO_IP:
                continue
            ip_str = dpkt.utils.inet_to_str(rec.rdata)
            if ip_str and ip_str not in ip_to_domain:
                ip_to_domain[ip_str] = qname

    return ip_to_domain
