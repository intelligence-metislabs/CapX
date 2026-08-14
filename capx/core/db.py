"""Embedded DuckDB analytics engine.

Ingests parsed packet metadata in micro-batches and executes vectorized
SQL aggregations (top talkers, protocol distribution, traffic spikes)
against an in-memory database with no external server or files.
"""

from __future__ import annotations

import duckdb

_SCHEMA = """
CREATE TABLE packets (
    frame_index  BIGINT,
    timestamp    DOUBLE,
    length       BIGINT,
    src_ip       VARCHAR,
    dst_ip       VARCHAR,
    src_port     INTEGER,
    dst_port     INTEGER,
    protocol     VARCHAR,
    flags        VARCHAR,
    dns_name     VARCHAR,
    dns_response BOOLEAN,
    dns_rcode    INTEGER,
    sni          VARCHAR
);
"""


class DuckDBEngine:
    """Thin wrapper around a DuckDB in-memory connection."""

    def __init__(self, batch_size: int = 10_000) -> None:
        self._conn = duckdb.connect()
        self._conn.execute(_SCHEMA)
        self._batch_size = batch_size

    @property
    def conn(self) -> duckdb.DuckDBPyConnection:
        return self._conn

    def ingest(self, rows: list[tuple]) -> None:
        """Bulk-insert a batch of packet tuples in one statement."""
        if not rows:
            return
        self._conn.executemany(
            "INSERT INTO packets VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            rows,
        )

    def ingest_streaming(self, packets, progress=None, task_id=None) -> int:
        """Ingest an iterator of packets, flushing in micro-batches.

        Returns the total number of rows inserted.
        """
        batch: list[tuple] = []
        count = 0
        for pkt in packets:
            batch.append(pkt.tuple)
            count += 1
            if len(batch) >= self._batch_size:
                self.ingest(batch)
                batch.clear()
                if progress is not None:
                    progress.update(task_id, completed=count)
        if batch:
            self.ingest(batch)
        if progress is not None:
            progress.update(task_id, completed=count)
        return count

    def query(self, sql: str) -> list:
        """Run an analytical query and return the result rows."""
        return self._conn.execute(sql).fetchall()

    def query_map(self, sql: str, params: list | tuple | None = None) -> list:
        """Run a parameterized query and return rows as dicts."""
        cur = self._conn.execute(sql, params or [])
        columns = [d[0] for d in cur.description]
        return [dict(zip(columns, row)) for row in cur.fetchall()]

    def top_talkers(self, top: int = 10, by_volume: bool = False) -> list[dict]:
        agg = "SUM(length) AS total_bytes" if by_volume else "COUNT(*) AS packets"
        order = "total_bytes DESC" if by_volume else "packets DESC"
        return self.query_map(
            f"""
            SELECT src_ip, {agg}
            FROM packets
            WHERE src_ip IS NOT NULL
            GROUP BY src_ip
            ORDER BY {order}
            LIMIT ?
            """,
            [top],
        )

    def protocol_distribution(self) -> list[dict]:
        return self.query_map(
            """
            SELECT protocol, COUNT(*) AS packets, SUM(length) AS total_bytes
            FROM packets
            GROUP BY protocol
            ORDER BY packets DESC
            """
        )

    def top_ports(self, top: int = 10) -> list[dict]:
        """Most-used transport ports, from either direction of a flow."""
        return self.query_map(
            """
            SELECT proto, port, COUNT(*) AS packets,
                   SUM(length) AS total_bytes,
                   COUNT(sni) AS sni_seen
            FROM (
                SELECT protocol AS proto, src_port AS port, length, sni
                FROM packets
                WHERE src_port IS NOT NULL AND src_port <> 0
                UNION ALL
                SELECT protocol AS proto, dst_port AS port, length, sni
                FROM packets
                WHERE dst_port IS NOT NULL AND dst_port <> 0
            ) flows
            GROUP BY proto, port
            ORDER BY packets DESC
            LIMIT ?
            """,
            [top],
        )

    def dns_breakdown(self, top: int = 10) -> list[dict]:
        """Top DNS query names with request/response tallies."""
        return self.query_map(
            """
            SELECT dns_name AS name,
                   COUNT(*) AS total,
                   COUNT(*) FILTER (WHERE NOT dns_response) AS queries,
                   COUNT(*) FILTER (
                       WHERE dns_response AND dns_rcode = 0
                   ) AS ok_responses,
                   COUNT(*) FILTER (
                       WHERE dns_response AND dns_rcode <> 0
                   ) AS failed_responses
            FROM packets
            WHERE dns_name IS NOT NULL
            GROUP BY dns_name
            ORDER BY total DESC
            LIMIT ?
            """,
            [top],
        )

    def tcp_flags(self) -> list[dict]:
        """TCP flag value histogram plus per-flag occurrence counts."""
        return self.query_map(
            """
            SELECT flags, COUNT(*) AS packets, SUM(length) AS total_bytes
            FROM packets
            WHERE protocol = 'TCP'
            GROUP BY flags
            ORDER BY packets DESC
            """
        )

    def sni_hosts(self) -> list[dict]:
        """Server hostnames observed via TLS/QUIC SNI, keyed by dest IP."""
        return self.query_map(
            """
            SELECT dst_ip AS ip, sni, COUNT(*) AS packets
            FROM packets
            WHERE sni IS NOT NULL
            GROUP BY dst_ip, sni
            ORDER BY packets DESC
            """
        )

    def tcp_health(self) -> dict:
        """Aggregate counts of key TCP control flags."""
        row = self.query_map(
            """
            SELECT
                COUNT(*) FILTER (WHERE POSITION('S' IN flags) > 0) AS syn,
                COUNT(*) FILTER (WHERE POSITION('A' IN flags) > 0) AS ack,
                COUNT(*) FILTER (WHERE POSITION('F' IN flags) > 0) AS fin,
                COUNT(*) FILTER (WHERE POSITION('R' IN flags) > 0) AS rst,
                COUNT(*) FILTER (WHERE POSITION('P' IN flags) > 0) AS push
            FROM packets
            WHERE protocol = 'TCP'
            """
        )[0]
        return row

    def top_connections(self, top: int = 10) -> list[dict]:
        return self.query_map(
            """
            SELECT src_ip, src_port, dst_ip, dst_port, protocol,
                   COUNT(*) AS packets, SUM(length) AS total_bytes
            FROM packets
            WHERE src_ip IS NOT NULL AND dst_ip IS NOT NULL
            GROUP BY src_ip, src_port, dst_ip, dst_port, protocol
            ORDER BY packets DESC
            LIMIT ?
            """,
            [top],
        )

    def time_series(self, interval: str = "1 min") -> list[dict]:
        seconds = _interval_seconds(interval)
        return self.query_map(
            """
            SELECT FLOOR(timestamp / ?) * ? AS bin,
                   COUNT(*) AS packets, SUM(length) AS total_bytes
            FROM packets
            GROUP BY bin
            ORDER BY bin
            """,
            [seconds, seconds],
        )

    def summary(self) -> dict:
        row = self.query_map(
            """
            SELECT COUNT(*) AS total_packets,
                   SUM(length) AS total_bytes,
                   MIN(timestamp) AS first_ts,
                   MAX(timestamp) AS last_ts,
                   COUNT(DISTINCT src_ip) AS unique_src,
                   COUNT(DISTINCT dst_ip) AS unique_dst
            FROM packets
            """
        )[0]
        return row

    def filter(self, src_ip: str | None = None, dst_ip: str | None = None,
               port: int | None = None, protocol: str | None = None,
               limit: int = 100) -> list[dict]:
        clauses = ["src_ip IS NOT NULL"]
        params: list = []
        if src_ip:
            clauses.append("(src_ip = ? OR dst_ip = ?)")
            params += [src_ip, src_ip]
        if dst_ip:
            clauses.append("dst_ip = ?")
            params.append(dst_ip)
        if port:
            clauses.append("(src_port = ? OR dst_port = ?)")
            params += [port, port]
        if protocol:
            clauses.append("UPPER(protocol) = UPPER(?)")
            params.append(protocol)
        where = " AND ".join(clauses)
        sql = f"""
            SELECT frame_index, timestamp, src_ip, src_port, dst_ip, dst_port,
                   protocol, length
            FROM packets
            WHERE {where}
            ORDER BY frame_index
            LIMIT ?
        """
        params.append(limit)
        return self.query_map(sql, params)

    def frame(self, frame_index: int) -> dict | None:
        rows = self.query_map(
            "SELECT * FROM packets WHERE frame_index = ?", [frame_index]
        )
        return rows[0] if rows else None

    def close(self) -> None:
        self._conn.close()


def _interval_seconds(interval: str) -> float:
    """Parse a simple DuckDB-style interval literal into seconds."""
    text = interval.strip().lower()
    try:
        return float(text)
    except ValueError:
        pass
    value = ""
    unit = ""
    for ch in text:
        if ch.isdigit() or ch == ".":
            value += ch
        elif ch.isalpha():
            unit += ch
    if not value:
        return 1.0
    multipliers = {
        "s": 1.0,
        "sec": 1.0,
        "second": 1.0,
        "seconds": 1.0,
        "m": 60.0,
        "min": 60.0,
        "minute": 60.0,
        "minutes": 60.0,
        "h": 3600.0,
        "hour": 3600.0,
        "hours": 3600.0,
        "d": 86400.0,
        "day": 86400.0,
        "days": 86400.0,
    }
    return float(value) * multipliers.get(unit, 1.0)
