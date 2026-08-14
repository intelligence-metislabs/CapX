# CapX Architecture & Design Specification

## System Overview

CapX is engineered as a decoupled, stream-first CLI application designed to parse and analyze network traffic captures (.pcap / .pcapng) with minimal memory consumption and maximum execution speed. A single sequential pass through the capture feeds three downstream consumers: a DuckDB analytics engine, a Layer 7 enrichment stage, and a set of threat/anomaly detectors.

## System Diagram

```
 ┌─────────────────────────────────────────────────────────┐
 │                   User CLI Interface                    │
 │                     (Typer + Rich)                      │
 └───────────────────────────┬─────────────────────────────┘
                             │ Commands / Arguments
                             ▼
 ┌─────────────────────────────────────────────────────────┐
 │                     CapX Core Engine                    │
 │  ┌──────────────────────────┐  ┌──────────────────────┐ │
 │  │ Streaming Parser         │  │ Layer 7 Analysis     │ │
 │  │ (dpkt, PCAP / PCAPng)    │─▶│ (DNS, TLS & QUIC SNI)│ │
 │  └──────────────────────────┘  └──────────────────────┘ │
 │  ┌──────────────────────────┐  ┌──────────────────────┐ │
 │  │ DuckDB In-Memory Engine  │  │ Threat Detection     │ │
 │  │ (SQL aggregation)        │  │ (scanner.py)         │ │
 │  └──────────────────────────┘  └──────────────────────┘ │
 └───────────────────────────┬─────────────────────────────┘
                             │ Formatted Output / Reports
                             ▼
 ┌─────────────────────────────────────────────────────────┐
 │            Terminal Output / Rich Rendering             │
 │               + JSON / HTML / CSV export                │
 └─────────────────────────────────────────────────────────┘
```

## Architectural Layers

### 1. CLI Presentation Layer (capx.cli)

- Built using Typer for type-safe parameter parsing and command routing.
- Formatted via Rich for visual output (Progress bars, tables, panels, colorization, hex views).
- Five commands: `summary`, `filter`, `inspect`, `scan`, `export`.

### 2. Packet Processing Layer (capx.core.parser)

- Utilizes dpkt for high-speed low-level binary frame decoding.
- Operates on a Streaming / Generator-based pipeline to process packets sequentially instead of loading full PCAP files into RAM.
- Auto-detects and supports both classic PCAP and PCAPng container formats from the file header.
- Extracts Layer 2–4 metadata (Ethernet, IPv4/IPv6, TCP/UDP/ICMP, TCP flags) plus L7 annotations (DNS, SNI).

### 3. Layer 7 Analysis Layer (capx.core.l7, capx.core.dns, capx.core.quic)

- Parses DNS query/response metadata (name, rcode, response flag) inline during ingestion (capx.core.l7).
- Extracts TLS ClientHello SNI from TCP/443 payloads (capx.core.l7).
- Decrypts QUIC v1 Initial packets using the RFC 9001 "Initial" keys to recover the ClientHello SNI without a keylog file (capx.core.quic).
- Builds an `IP -> domain` map from DNS A/AAAA answers so summaries show readable hostnames instead of opaque PTR records (capx.core.dns).

### 4. Analytics Engine Layer (capx.core.db)

- Uses DuckDB in-memory storage for high-performance vectorized aggregation.
- Ingests parsed metadata in micro-batches (10k rows) to optimize batch insert speeds.
- Executes analytical SQL for top talkers (packets/volume), top connections, port/service stats, protocol distribution, DNS breakdown, TCP health & flag histograms, SNI hosts, and time series.

### 5. Threat Detection Layer (capx.core.scanner)

- **Port scan / host sweep / subnet sweep** - sliding-window fan-out analysis; established TCP handshakes and mDNS/SSDP broadcast noise are excluded to avoid false positives.
- **DNS tunneling** - flags long labels, excessive label counts, and oversized query names.
- **Cleartext credentials** - keyword scans of plaintext payloads (HTTP, FTP, Telnet, POP3, IMAP, SMTP).
- **Risky ports** - inbound contact with attack-prone ports (SMB, RDP, Telnet, MSSQL, MySQL, VNC, Redis, Memcached, ...).
- **TCP floods** - rate-based SYN and RST flood detection over sliding windows.
- Emits typed, severity-graded `Finding` records (low / medium / high) consumed by `capx scan` and by `capx summary`'s weighted threat score.

## Tech Stack & Rationale

| Component | Technology | Rationale |
| --- | --- | --- |
| CLI Framework | Typer (Click-based) | Clean Type Hints, autocompletion, and robust CLI subcommand routing. |
| Terminal UI | Rich | Native terminal rendering for tables, panels, live progress bars, and hex views. |
| Parser Engine | dpkt | Low overhead Python C-bindings, 10–20x faster than Scapy. |
| Analytical DB | DuckDB | Embedded OLAP engine capable of querying millions of rows in milliseconds. |
| Crypto | cryptography | HKDF / AES-ECB / AES-GCM primitives for QUIC Initial decryption. |
| Binary Packaging | PyInstaller | Enables compiling CapX into a single standalone binary for cross-platform distribution. |

## Data Flow Pipeline

1. **Invocation** - User executes `capx [command] [options] <pcap_file>`.
2. **Stream Initialization** - capx.core.parser opens a binary read stream to the file and auto-detects PCAP vs PCAPng.
3. **Frame Extraction** - Frames are unpacked sequentially; metadata tuples (index, timestamp, length, src_ip, dst_ip, src_port, dst_port, protocol, flags, dns_name, dns_response, dns_rcode, sni) are assembled.
4. **L7 Enrichment** - DNS, TLS SNI, and QUIC SNI fields are populated inline during parsing.
5. **Ingestion** - Micro-batches are inserted into the DuckDB packets table.
6. **Threat Detection** - Detectors stream over the same packet iterator and emit severity-graded findings.
7. **Query & Render** - SQL queries aggregate stats, and Rich renders tables / alerts to stdout; `capx export` serializes the same results to JSON, HTML, or CSV.
