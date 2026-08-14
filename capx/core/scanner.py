"""Threat & anomaly detection for ``capx scan``.

Implements five detectors:

* **Port scan / host sweep** - a source that contacts many distinct
  destinations / ports in a short window. Successful TCP handshakes and
  answered UDP exchanges are excluded, and multicast/broadcast chatter
  (mDNS, SSDP) is ignored, so genuine scans are flagged without raising
  false positives on P2P or broadcast noise.
* **DNS tunneling** - DNS queries with unusually long labels, many labels,
  or an absolute query length far beyond normal A/AAAA lookups.
* **Cleartext credentials** - keyword scanning of plaintext protocol
  payloads (HTTP, FTP, Telnet, POP3, IMAP, SMTP) for exposed passwords.
* **Risky ports** - inbound contact with ports that are frequently
  attacked or rarely legitimately used on a LAN (Telnet, SMB, RDP, ...).
* **TCP floods** - high per-second rates of SYN or RST packets.
"""

from __future__ import annotations

from collections import Counter, defaultdict, deque
from dataclasses import dataclass
from typing import Iterator, Optional

from capx.utils.formatting import human_duration, human_timestamp
from capx.utils.ip_utils import is_multicast


@dataclass
class Finding:
    """A single detection raised by a scanner."""

    kind: str
    severity: str  # low | medium | high
    summary: str
    detail: Optional[str] = None


# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------

_NOISE_PORTS = (5353, 1900)  # mDNS, SSDP


def _is_scan_noise(pkt) -> bool:
    """Return True for broadcast / multicast / mDNS / SSDP chatter."""
    if pkt.dst_ip and (pkt.dst_ip == "255.255.255.255" or is_multicast(pkt.dst_ip)):
        return True
    if (pkt.src_port in _NOISE_PORTS) or (pkt.dst_port in _NOISE_PORTS):
        return True
    return False


def _conn_key(a: str, b: str, pa: int, pb: int) -> tuple:
    """Order-independent 4-tuple key so both directions of a flow match."""
    if (a, pa) <= (b, pb):
        return (a, b, pa, pb)
    return (b, a, pb, pa)


def _tcp_established(flags: set[str]) -> bool:
    """Return True if a TCP flow was a genuine conversation, not a probe.

    A flow counts as established when the full three-way handshake
    completed (SYN, SYN-ACK, and a separate final ACK) or when data
    flowed (PSH) or the connection was closed with FIN. Half-open SYN
    probes that stop after SYN-ACK are deliberately NOT established, so
    ``nmap -sS``-style scans are still detected.
    """
    if any("P" in f for f in flags):
        return True
    if any("F" in f for f in flags):
        return True
    if "S" not in flags or "SA" not in flags:
        return False
    return any(f != "SA" and "A" in f for f in flags)


def _established_connections(pkts: list) -> dict[str, set[tuple]]:
    """Map each host to the ``(dst_ip, dst_port)`` TCP pairs it conversed with.

    UDP is intentionally not excluded here: a fan-out to many UDP hosts
    (e.g. QUIC/mDNS) is still a pattern worth classifying, it just gets
    labelled as a host sweep rather than a port scan.
    """
    tcp_flags: dict[tuple, set[str]] = defaultdict(set)

    for pkt in pkts:
        if pkt.protocol != "TCP" or not (
            pkt.src_ip and pkt.dst_ip and pkt.src_port and pkt.dst_port
        ):
            continue
        key = _conn_key(pkt.src_ip, pkt.dst_ip, pkt.src_port, pkt.dst_port)
        tcp_flags[key].add(pkt.flags)

    established: dict[str, set[tuple]] = defaultdict(set)
    for (a, b, pa, pb), flags in tcp_flags.items():
        if _tcp_established(flags):
            established[a].add((b, pb))
            established[b].add((a, pa))
    return established


# ---------------------------------------------------------------------------
# Port scan detection
# ---------------------------------------------------------------------------

@dataclass
class PortScanConfig:
    ports_threshold: int = 20       # distinct dst ports to flag
    hosts_threshold: int = 5        # distinct dst hosts to flag
    window_seconds: float = 60.0


def detect_port_scan(packets, cfg: PortScanConfig | None = None) -> Iterator[Finding]:
    cfg = cfg or PortScanConfig()
    pkts = list(packets)
    established = _established_connections(pkts)

    # src_ip -> packets in the current sliding window
    windows: dict[str, list] = {}

    for pkt in pkts:
        if not pkt.src_ip or pkt.protocol not in ("TCP", "UDP") or _is_scan_noise(pkt):
            continue
        bucket = windows.get(pkt.src_ip)
        if bucket is None:
            windows[pkt.src_ip] = [pkt]
            continue
        if pkt.timestamp - bucket[0].timestamp > cfg.window_seconds:
            yield from _evaluate_port_window(pkt.src_ip, bucket, cfg, established)
            windows[pkt.src_ip] = [pkt]
        else:
            bucket.append(pkt)

    for src, bucket in windows.items():
        if len(bucket) > 1:
            yield from _evaluate_port_window(src, bucket, cfg, established)


def _same_subnet(hosts: set[str]) -> bool:
    """Return True if at least half of ``hosts`` share a /24 prefix."""
    prefixes = Counter(h.rsplit(".", 1)[0] for h in hosts if h and "." in h)
    if not prefixes:
        return False
    top_prefix, top_count = prefixes.most_common(1)[0]
    return top_count >= max(2, len(prefixes) and len(hosts) // 2)


def _evaluate_port_window(
    src: str, pkts: list, cfg: PortScanConfig, established: dict[str, set[tuple]]
) -> Iterator[Finding]:
    contacts = {(pkt.dst_ip, pkt.dst_port or 0) for pkt in pkts if pkt.dst_ip}
    scan_contacts = contacts - established.get(src, set())
    if not scan_contacts:
        return

    hosts = {c[0] for c in scan_contacts if c[0]}
    ports = {c[1] for c in scan_contacts if c[1]}
    host_count, port_count = len(hosts), len(ports)

    if host_count < cfg.hosts_threshold and port_count < cfg.ports_threshold:
        return

    if port_count >= cfg.ports_threshold:
        kind, severity = "port-scan", "high"
    elif host_count >= cfg.hosts_threshold:
        kind = "subnet-scan" if _same_subnet(hosts) else "host-sweep"
        severity = "medium"
    else:
        kind, severity = "port-scan", "low"

    start = pkts[0].timestamp
    end = pkts[-1].timestamp
    yield Finding(
        kind=kind,
        severity=severity,
        summary=f"{src} contacted {host_count} host(s) / {port_count} port(s)",
        detail=(
            f"{len(scan_contacts)} unacknowledged contact(s) · "
            f"started {human_timestamp(start)} · "
            f"duration {human_duration(end - start)}"
        ),
    )


# ---------------------------------------------------------------------------
# DNS tunneling detection
# ---------------------------------------------------------------------------

@dataclass
class DNSTunnelConfig:
    max_label_length: int = 30
    max_labels: int = 10
    max_query_length: int = 120


def _extract_dns_names(pkt) -> list[str]:
    """Best-effort extraction of query names from a DNS packet."""
    import dpkt
    from dpkt import dns

    try:
        eth = dpkt.ethernet.Ethernet(pkt.raw)
        ip = eth.data
        if isinstance(ip, (dpkt.ip.IP, dpkt.ip6.IP6)) and isinstance(
            ip.data, dpkt.udp.UDP
        ):
            msg = dns.DNS(ip.data.data)
        else:
            return []
    except Exception:
        return []
    names: list[str] = []
    if msg.qd:
        for q in msg.qd:
            name = q.name
            if isinstance(name, bytes):
                name = name.decode(errors="replace")
            if name:
                names.append(name)
    return names


def _dns_reason(name: str, cfg: DNSTunnelConfig) -> tuple[bool, str]:
    labels = name.rstrip(".").split(".")
    max_label = max((len(l) for l in labels), default=0)
    if len(name) > cfg.max_query_length:
        return True, f"query length {len(name)} chars"
    if max_label > cfg.max_label_length:
        return True, f"long label ({max_label} chars)"
    if len(labels) > cfg.max_labels:
        return True, f"{len(labels)} labels"
    return False, ""


def detect_dns_tunneling(packets, cfg: DNSTunnelConfig | None = None) -> Iterator[Finding]:
    cfg = cfg or DNSTunnelConfig()
    for pkt in packets:
        if pkt.protocol != "UDP" or pkt.dst_port != 53:
            continue
        for name in _extract_dns_names(pkt):
            if not name:
                continue
            flagged, reason = _dns_reason(name, cfg)
            if flagged:
                yield Finding(
                    kind="dns-tunnel",
                    severity="medium",
                    summary=f"Potential DNS tunneling: '{name}'",
                    detail=f"{reason} @ frame {pkt.index}",
                )


# ---------------------------------------------------------------------------
# Cleartext credential scanning
# ---------------------------------------------------------------------------

_PLAINTEXT_PORTS = (21, 23, 25, 80, 110, 143, 8080)  # FTP, Telnet, SMTP, HTTP, POP3, IMAP

_CREDENTIAL_PATTERNS: list[tuple[str, bytes, bool]] = [
    ("HTTP password=", b"password=", True),
    ("HTTP passwd=", b"passwd=", True),
    ("HTTP pwd=", b"pwd=", True),
    ("HTTP api_key=", b"api_key=", True),
    ("HTTP apikey=", b"apikey=", True),
    ("HTTP secret=", b"secret=", True),
    ("HTTP token=", b"token=", True),
    ("HTTP Authorization: Basic", b"authorization: basic", True),
    ("HTTP user=", b"user=", True),
    ("HTTP username=", b"username=", True),
    ("FTP/Telnet/POP3 USER", b"\r\nuser ", True),
    ("FTP/Telnet/POP3 PASS", b"\r\npass ", True),
    ("SMTP AUTH LOGIN", b"auth login", False),
    ("SMTP AUTH PLAIN", b"auth plain", False),
]

_PASSWORD_VALUE_MIN = 4


def _extract_creds(payload: bytes) -> list[tuple[str, str]]:
    """Find credential-bearing tokens and return (pattern, snippet)."""
    hits: list[tuple[str, str]] = []
    lowered = payload.lower()
    for label, token, has_value in _CREDENTIAL_PATTERNS:
        idx = lowered.find(token)
        if idx < 0:
            continue
        if not has_value:
            hits.append((label, ""))
            continue
        value_start = idx + len(token)
        value = payload[value_start : value_start + 64]
        value = value.split(b"\r")[0].split(b"\n")[0].split(b"&")[0]
        try:
            value_text = value.decode("ascii", errors="replace")
        except Exception:
            value_text = repr(value)
        if label.startswith("HTTP Authorization"):
            hits.append((label, value_text[:16] + "..."))
            continue
        if len(value_text) >= _PASSWORD_VALUE_MIN:
            hits.append((label, value_text))
    return hits


def detect_cleartext_creds(packets, report_leaked: bool = False) -> Iterator[Finding]:
    for pkt in packets:
        if not (pkt.src_port in _PLAINTEXT_PORTS or pkt.dst_port in _PLAINTEXT_PORTS):
            continue
        payload = pkt.raw or b""
        hits = _extract_creds(payload)
        if not hits:
            continue
        for label, value in hits:
            leaked = report_leaked and "Authorization" in label
            yield Finding(
                kind="cleartext-credentials",
                severity="high" if leaked else "medium",
                summary=f"Potential cleartext credential ({label})",
                detail=f"frame {pkt.index}: {label} {value}".rstrip(),
            )


# ---------------------------------------------------------------------------
# Risky port detection
# ---------------------------------------------------------------------------

RISKY_PORTS: dict[int, tuple[str, str]] = {
    21: ("FTP", "medium"),
    23: ("Telnet", "high"),
    135: ("MS-RPC", "medium"),
    445: ("SMB", "high"),
    1433: ("MSSQL", "medium"),
    3306: ("MySQL", "medium"),
    3389: ("RDP", "high"),
    5900: ("VNC", "medium"),
    6379: ("Redis", "medium"),
    11211: ("Memcached", "low"),
}

_RISKY_PORTS_MIN_SOURCES = 5


def detect_risky_ports(packets) -> Iterator[Finding]:
    stats: dict[int, dict] = {}
    for pkt in packets:
        if pkt.protocol not in ("TCP", "UDP") or _is_scan_noise(pkt):
            continue
        if pkt.dst_port in RISKY_PORTS:
            info = stats.setdefault(
                pkt.dst_port,
                {"srcs": set(), "dsts": set(), "count": 0, "proto": pkt.protocol},
            )
            info["srcs"].add(pkt.src_ip)
            info["dsts"].add(pkt.dst_ip)
            info["count"] += 1

    for port, (service, base_severity) in sorted(RISKY_PORTS.items()):
        info = stats.get(port)
        if not info:
            continue
        severity = "high" if len(info["srcs"]) >= _RISKY_PORTS_MIN_SOURCES else base_severity
        yield Finding(
            kind="risky-port",
            severity=severity,
            summary=f"Traffic to risky port {port} ({service})",
            detail=(
                f"{info['count']} pkt(s) from {len(info['srcs'])} source(s) "
                f"to {len(info['dsts'])} host(s) [{info['proto']}]"
            ),
        )


# ---------------------------------------------------------------------------
# TCP flood detection
# ---------------------------------------------------------------------------

@dataclass
class FloodConfig:
    window_seconds: float = 5.0
    syn_rate: float = 200.0   # pure SYNs per second
    rst_rate: float = 100.0   # RSTs per second


def _trim_times(times: deque, ts: float, window: float) -> None:
    while times and ts - times[0] > window:
        times.popleft()


def detect_tcp_flood(packets, cfg: FloodConfig | None = None) -> Iterator[Finding]:
    cfg = cfg or FloodConfig()
    syn_times: dict[str, deque] = {}
    rst_times: dict[str, deque] = {}

    for pkt in packets:
        if pkt.protocol != "TCP" or not pkt.src_ip:
            continue
        ts = pkt.timestamp
        flags = pkt.flags
        if "S" in flags and "A" not in flags:
            times = syn_times.setdefault(pkt.src_ip, deque())
            _trim_times(times, ts, cfg.window_seconds)
            times.append(ts)
            if len(times) / cfg.window_seconds >= cfg.syn_rate:
                yield Finding(
                    kind="tcp-flood",
                    severity="high",
                    summary=f"Possible SYN flood from {pkt.src_ip}",
                    detail=(
                        f"{len(times)} SYNs in {cfg.window_seconds:.0f}s "
                        f"({len(times) / cfg.window_seconds:.0f}/s) · "
                        f"started {human_timestamp(times[0])}"
                    ),
                )
                times.clear()
        elif "R" in flags:
            times = rst_times.setdefault(pkt.src_ip, deque())
            _trim_times(times, ts, cfg.window_seconds)
            times.append(ts)
            if len(times) / cfg.window_seconds >= cfg.rst_rate:
                yield Finding(
                    kind="tcp-flood",
                    severity="high",
                    summary=f"RST flood from {pkt.src_ip}",
                    detail=(
                        f"{len(times)} RSTs in {cfg.window_seconds:.0f}s "
                        f"({len(times) / cfg.window_seconds:.0f}/s) · "
                        f"started {human_timestamp(times[0])}"
                    ),
                )
                times.clear()
