# CapX Project Context & Vision

## Project Overview

CapX was conceived to address the need for a fast, command-line-native packet capture analyzer that bridges the gap between basic tools like tcpdump and heavy GUI suites like Wireshark.

## Primary Objectives

1. **High Performance** - Maintain low RAM usage and fast execution even when analyzing PCAP files hundreds of megabytes in size.
2. **Developer & Analyst Ergonomics** - Provide a clean, readable CLI interface with rich formatting and intuitive subcommands.
3. **Actionable Security Insights** - Go beyond simple traffic summaries by providing threat scanning capabilities (Port Scanning detection, DNS tunneling, cleartext credential checks, risky port contact, and TCP floods).
4. **Zero External DB Dependencies** - Use embedded, self-contained dependencies (DuckDB) so users can run `pip install` and start analyzing immediately.

## Target Use Cases

- **Incident Response & Triage** - Quick inspection of network artifacts during security investigations.
- **Network Troubleshooting** - Identifying bandwidth hogs, top talkers, and broken connections from server logs.
- **Automation & Scripting** - Integrating CapX into CI/CD pipelines or automated security evaluation scripts.

## Development Roadmap

### Phase 1: Core Engine & Basic CLI (Complete)

- [x] Project architecture & structure definition.
- [x] Streaming parser integration (dpkt), with classic PCAP and PCAPng support.
- [x] Embedded SQL analytics engine (DuckDB).
- [x] Basic summary statistics subcommand (capx summary).

### Phase 2: Filtering & Inspection (Complete)

- [x] Implement capx filter command for IP/Port/Protocol criteria.
- [x] Implement capx inspect subcommand with Rich-formatted Hex/ASCII viewer.
- [x] Add Protocol Dissector (color-coded L2/L3/L4 field breakdown) to capx inspect.
- [x] Add Timestamp Formatter (local / UTC time via capx inspect --tz).

### Phase 3: Threat Detection & Rules (Complete)

- [x] Implement capx scan for Port Scan detection algorithms.
- [x] Add DNS Tunneling detection logic.
- [x] Add Cleartext payload keyword scanning (HTTP passwords, API keys).
- [x] Add Risky Port detection (SMB, RDP, Telnet, MSSQL, MySQL, VNC, Redis, Memcached).
- [x] Add TCP flood detection (SYN / RST rate-based).
- [x] Add Layer 7 intelligence (DNS metadata, TLS/QUIC SNI) to enrich summaries.

### Phase 4: Export & Distribution

- [x] Add JSON, HTML, and CSV export functions (capx export).
- [ ] Single binary compilation using PyInstaller (capx.exe / capx).

### Next Steps

- [ ] Live capture from a network interface (capx capture).
- [ ] Additional detectors (ARP spoofing, SSH brute force, beaconing).
- [ ] Configurable scan thresholds via a TOML/YAML config file.
- [ ] Cross-capture baseline comparison reports.
