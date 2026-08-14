# CapX 🚀

![Project Screenshot](screen3.png)

CapX is a fast, lightweight, and modern Command Line Interface (CLI) tool designed for analyzing packet capture (.pcap / .pcapng) files. Powered by Python, dpkt, DuckDB, Typer, and Rich, CapX provides deep packet inspection, streaming analysis, SQL-based statistical analytics, Layer 7 intelligence, and anomaly detection without high memory overhead.

## Key Features

⚡ **Streaming PCAP Processing**: Parses both classic PCAP and PCAPng frames sequentially using dpkt to maintain low memory usage even with large capture files.

📊 **Embedded SQL Analytics**: Utilizes DuckDB in-memory database to run high-speed SQL queries for bandwidth statistics, top talkers, protocol distribution, TCP health, and time series.

🔍 **Layer 7 Intelligence**: Extracts DNS query/response metadata, TLS ClientHello SNI, and decrypts QUIC v1 Initial packets to recover SNI without a keylog file.

🎨 **Rich Terminal UI**: Formatted terminal outputs featuring progress bars, colored tables, syntax-highlighted outputs, and hex view inspecting.

🧩 **Protocol Dissector**: `capx inspect` color-codes Layer 2 / Layer 3 / Layer 4 headers (Ethernet, IPv4/IPv6, TCP/UDP/ICMP) as individual fields, so frames can be read without decoding hex.

🕒 **Flexible Timestamps**: Unix epoch values are rendered as human-readable local or UTC clock times via `capx inspect --tz`.

🛠️ **Deep Filtering & Inspection**: Filter traffic by IP, port, or protocol, and view detailed frame-level Hex/ASCII breakdowns.

🛡️ **Threat & Anomaly Scanning**: Detect suspicious network activity — Port Scans, DNS Tunneling, cleartext credential exposure, risky port contact, and TCP floods — with a summary risk score.

📦 **Multi-Format Export**: Export analysis results to JSON, HTML, or CSV reports, including a Protocol Dissection (L2/L3/L4 hierarchy) section and timezone-aware timestamps.

## Installation

### Prerequisites

- Python >= 3.9

### Local Development Setup

```bash
# Clone the repository
git clone https://github.com/intelligence-metislabs/CapX.git
cd CapX

# Install in editable mode
pip install -e .
```

## Command Usage

```bash
# Display summary statistics, top talkers, DNS breakdown, and threat score
capx summary sample.pcap --top 10

# Restrict the summary to a single port or IP
capx summary sample.pcap --port 443
capx summary sample.pcap --ip 192.168.1.50

# Filter traffic by IP or protocol
capx filter sample.pcap --ip 192.168.1.50 --proto TCP

# Inspect a frame: protocol dissection (L2/L3/L4) + Hex/ASCII dump
capx inspect sample.pcap 42

# Timestamps: choose local (default) or UTC time
capx inspect sample.pcap 42 --tz utc

# Run all security and anomaly scans
capx scan sample.pcap

# Run a single scan type
capx scan sample.pcap --type port-scan

# Export a JSON, HTML, or CSV report
capx export sample.pcap -o report -f json

# Timestamps in the report: local (default) or UTC
capx export sample.pcap -o report -f html --tz utc
```

### Scan Types

`capx scan` supports the following `--type` values (default: `all`):

| Type | Detects |
| --- | --- |
| `port-scan` | Port scans, host sweeps, and subnet sweeps (genuine TCP handshakes excluded to avoid P2P/broadcast false positives) |
| `dns-tunnel` | DNS tunneling via long labels, excessive labels, or oversized queries |
| `cleartext-creds` | Plaintext credentials over HTTP, FTP, Telnet, POP3, IMAP, SMTP |
| `risky-ports` | Inbound contact with attack-prone ports (SMB, RDP, Telnet, MSSQL, MySQL, VNC, Redis, ...) |
| `tcp-flood` | High-rate SYN or RST floods |

## Building a Standalone Binary

Use PyInstaller to compile CapX into a single self-contained executable (`capx` on Linux/macOS, `capx.exe` on Windows):

```bash
# Install the dev dependency
pip install -e .[dev]

# Build the binary
pyinstaller capx.spec

# Run it
./dist/capx --version
```

## Project Structure

```
capx/
├── capx/                     # Main source package
│   ├── main.py               # Typer CLI entrypoint
│   ├── cli/                  # CLI command handlers
│   │   ├── summary_cmd.py    # capx summary
│   │   ├── filter_cmd.py     # capx filter
│   │   ├── inspect_cmd.py    # capx inspect
│   │   ├── scan_cmd.py       # capx scan
│   │   └── export_cmd.py     # capx export
│   ├── core/                 # Streaming parser, analytics, L7, threat detection
│   │   ├── parser.py         # Streaming PCAP / PCAPng decoder (dpkt)
│   │   ├── db.py             # DuckDB analytics engine
│   │   ├── l7.py             # DNS metadata + TLS/QUIC SNI extraction
│   │   ├── dns.py            # IP -> domain mapping from DNS answers
│   │   ├── quic.py           # QUIC v1 Initial decryption for SNI
│   │   └── scanner.py        # Threat & anomaly detectors
│   └── utils/                # Formatting, Hex Viewer, IP utilities
├── capx.spec                # PyInstaller build spec (standalone binary)
├── architecture.md           # System architecture overview
├── context.md                # Project context & development roadmap
└── pyproject.toml            # Build configuration & dependencies
```

## Further Reading

- [architecture.md](architecture.md) — system design & data flow
- [context.md](context.md) — project vision & development roadmap
