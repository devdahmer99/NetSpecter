# NetSpecter

Professional Network Intelligence, Discovery, Protocol Analysis, Monitoring, and Security Observability CLI/TUI written in Rust for Linux (**Kali Linux**, **Debian**, **Ubuntu**, **Parrot OS**).

## Workspace Architecture (Phases 1–8)

| Crate | Responsibility |
|---|---|
| `crates/netspecter-core` | Core domain models (`NetworkAsset`, `NetworkInterface`, `RouteEntry`, `NeighborEntry`, `PortScanResult`, `ServiceFingerprint`, `TlsCertificateInfo`, `AuditEvent`), IPv4/IPv6 CIDR arithmetic, OUI MAC vendor lookup, TOML config, and explicit scope validation. |
| `crates/netspecter-discovery` | Linux network interface discovery (`getifaddrs` + `/sys/class/net`), IPv4/IPv6 routing table & gateway parsing (`/proc/net/route`, `/proc/net/ipv6_route`), ARP/IPv6 Neighbor cache (`/proc/net/arp`, `ip -6 neigh`), and async rate-limited host discovery with reverse DNS (`getnameinfo`). |
| `crates/netspecter-scanner` | Scope-enforced TCP Connect & UDP port discovery, scan profiles (`Conservative`, `Standard`, `Comprehensive` with explicit wide-network confirmation), non-intrusive service/banner fingerprinting, and pure-Rust TLS X.509 certificate metadata inspection (`x509-parser`). |
| `crates/netspecter-protocol` | Resilient L2–L7 packet dissectors (Ethernet II, VLAN 802.1Q, ARP, Wi-Fi 802.11, IPv4, IPv6, ICMP, ICMPv6, TCP, UDP, DNS, DHCP, HTTP, TLS ClientHello/SNI/ALPN/JA3, SSH, FTP, SMTP, SMB, SNMP, NTP, MQTT, QUIC, Modbus), Packet Tree & Hex/ASCII inspector, and authorized `SSLKEYLOGFILE` metadata store. |
| `crates/netspecter-capture` | `libpcap`-backed `LiveCaptureProvider` and `PcapFileProvider` (PCAP/PCAPNG) with BPF filtering, drop stats, PCAP recording, and a non-blocking bounded-channel async pipeline. |
| `crates/netspecter-flow` | Bidirectional TCP/UDP flow tracking, Top Talkers/Protocols/Ports analytics, TCP anomaly detection (retransmissions, out-of-order, resets, long-lived, volume), and live Linux bandwidth (`/proc/net/dev`) & active socket (`/proc/net/{tcp,udp}`) monitoring. |
| `crates/netspecter-topology` | Infrastructure graph builder distinguishing `PhysicalTopology`, `LogicalTopology`, and `ObservedCommunicationTopology` with confidence scores and Graphviz DOT / JSON export. |
| `crates/netspecter-wifi` | Linux wireless adapter capability detection (monitor mode & 6 GHz check without altering active connections), `iw` scan parsing, 2.4/5/6 GHz channel mapping, overlap detection, and congestion reporting. |
| `crates/netspecter-detect` | Configurable anomaly detection rules (`NS-ASSET-*`, `NS-SVC-*`, `NS-TLS-*`, `NS-FLOW-*`, `NS-DNS-*`) across `Informational`/`Low`/`Medium`/`High`/`Critical` severities. |
| `crates/netspecter-report` | Multi-format intelligence reporting (**JSON**, **CSV**, **Markdown**, **HTML**, **DOT**). |
| `crates/netspecter-storage` | SQLite persistence (`rusqlite` bundled, WAL mode, foreign keys), versioned schema migrations, inventory change tracking (`network_events`), audit logs, and retention pruning. |
| `crates/netspecter-tui` | Interactive 12-view **Ratatui** terminal UI with keyboard navigation, live bandwidth sparkline, and search filtering. |
| `crates/netspecter-cli` | `netspecter` CLI binary with `table` and `json` formatting, argument validation, and audit logging. |

## Native Dependencies (Debian / Ubuntu / Kali / Parrot OS)

```bash
sudo apt-get update
sudo apt-get install -y build-essential pkg-config libpcap-dev iproute2 iputils-ping iw
```

Optional capability grant for non-root live packet capture:

```bash
sudo setcap cap_net_raw,cap_net_admin=eip ./target/release/netspecter
```

## Build & Quality Gates

```bash
cargo fmt --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test
cargo build --release
```

## CLI Reference

```bash
# Interfaces & CIDR
netspecter interfaces
netspecter cidr 192.168.1.0/24

# Discovery
netspecter discovery local
netspecter discovery subnet 192.168.1.0/24
netspecter discovery hosts --active-only
netspecter discovery routes
netspecter discovery neighbors

# Port & Service Scanning (Scoped)
netspecter scan host 192.168.1.1 --profile standard
netspecter scan subnet 192.168.1.0/28 --profile conservative
netspecter scan ports 192.168.1.1 --ports 22,80,443,8080 --udp
netspecter scan services 192.168.1.1

# Packet Capture & Offline PCAP Analysis
netspecter capture --list-devices
netspecter capture -i eth0 -f "tcp port 443 or udp port 53" -c 100 -w lab.pcap
netspecter analyze pcap lab.pcap --protocol tls --tree
netspecter analyze packet lab.pcap --id 1 --hex
netspecter analyze flows lab.pcap --top 10

# Real-Time Monitoring
netspecter monitor live --interval-ms 1000 -n 10
netspecter monitor bandwidth -i eth0
netspecter monitor connections --state ESTABLISHED

# Topology
netspecter topology discover
netspecter topology show --layer logical
netspecter topology export --export-format dot -o topology.dot

# Wi-Fi Intelligence
netspecter wifi access-points --adapters
netspecter wifi scan --cached
netspecter wifi channels

# Detection, Baseline Drift, SIEM & Reporting
netspecter alerts --evaluate --rules config/rules.example.toml --plugin-dir ~/.config/netspecter/plugins
netspecter baseline save --name prod-lab -o baseline.json
netspecter baseline diff baseline.json --emit-alerts
netspecter siem --siem-format ecs -o alerts.ecs.ndjson
netspecter siem --siem-format cef
netspecter siem --siem-format syslog
netspecter watch --interval-secs 60 --baseline baseline.json --siem-log watch.ecs.ndjson
netspecter report --report-format html -o report.html
netspecter report --report-format markdown -o report.md

# Deep Protocol Audits, Traceroute, Audit Trail & Benchmarks
netspecter analyze stream lab.pcap --stream-index 0 --hex
netspecter analyze dns lab.pcap --top 15
netspecter audit-tls 192.168.1.1 --port 443
netspecter topology traceroute 192.168.1.1
netspecter audit --limit 25
netspecter bench --iterations 10000

# Shell Autocompletion & Debian/Kali .deb Packaging
netspecter completions bash > ~/.local/share/bash-completion/completions/netspecter
bash packaging/build-deb.sh

# Interactive 12-View TUI & Embedded Web Dashboard
netspecter tui
netspecter web --bind 127.0.0.1:8080
netspecter web --bind 0.0.0.0:8080 --api-token "change-me-strong-token"
```

## TUI Keybindings

- `Tab` / `Shift+Tab` or `l` / `h` or `1`–`9`, `0`, `-`, `=`: Switch across all 12 views
- `j` / `k` or `↓` / `↑`: Navigate table rows
- `/`: Interactive live search filter (`Enter`/`Esc` to apply)
- `r`: Manual refresh of live OS telemetry and SQLite inventory
- `q` or `Ctrl+C`: Exit cleanly

## Security by Design

- Public internet targets are disabled by default (`scope.allow_public_targets = false`).
- Wide `Comprehensive` subnet scans (`> 16` hosts) require explicit `--confirm-comprehensive`.
- Raw SYN stealth evasion, automatic MITM, deauthentication attacks, and third-party credential harvesting are strictly excluded.
- Full packet payloads are not stored in SQLite by default (`storage.store_packet_payloads = false`).
- Every active discovery, scan, capture, and evaluation action is logged to `audit_logs`.
