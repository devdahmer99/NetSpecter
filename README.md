# NetSpecter

Professional Network Intelligence, Discovery, and Security Monitoring CLI/TUI written in Rust for Linux (Kali Linux, Debian, Ubuntu, Parrot OS).

## Architecture (Phases 1–3)

NetSpecter is organized as a modular Cargo workspace:

- `crates/netspecter-core`: Core domain models (`NetworkAsset`, `NetworkInterface`, `RouteEntry`, `NeighborEntry`, `PortScanResult`, `ServiceFingerprint`, `TlsCertificateInfo`, `AuditEvent`), IPv4/IPv6 CIDR subnet arithmetic, OUI MAC vendor lookup, TOML configuration, and explicit scope enforcement.
- `crates/netspecter-discovery`: Linux network interface discovery (`getifaddrs` + `/sys/class/net`), IPv4/IPv6 routing table & gateway parsing (`/proc/net/route`, `/proc/net/ipv6_route`), ARP & IPv6 Neighbor Discovery cache inspection (`/proc/net/arp`, `ip -6 neigh`), and async rate-limited host discovery with reverse DNS (`getnameinfo`).
- `crates/netspecter-scanner`: Scope-enforced TCP Connect & UDP port discovery, scan profiles (`Conservative`, `Standard`, `Comprehensive`), non-intrusive service banner & version detection, and pure-Rust TLS certificate metadata inspection (`x509-parser`).
- `crates/netspecter-protocol`: Resilient L2–L7 packet dissectors (Ethernet II, VLAN 802.1Q, ARP, Wi-Fi 802.11, IPv4, IPv6, ICMP, ICMPv6, TCP, UDP, DNS, DHCP, HTTP, TLS ClientHello/SNI/ALPN/JA3, SSH, FTP, SMTP, SMB, SNMP, NTP, MQTT, QUIC, Modbus), Packet Tree & Hex/ASCII inspector, and authorized `SSLKEYLOGFILE` metadata store.
- `crates/netspecter-capture`: `libpcap`-backed `LiveCaptureProvider` and `PcapFileProvider` (PCAP/PCAPNG) with BPF filtering, drop stats, and a non-blocking bounded-channel async pipeline.
- `crates/netspecter-storage`: SQLite persistence engine (`rusqlite` with bundled SQLite, WAL mode, foreign keys), versioned schema migrations, inventory change tracking, port/service & packet metadata persistence, audit logs, and retention pruning.
- `crates/netspecter-cli`: `netspecter` CLI binary with `table` and `json` output formatting, argument validation, and audit logging.

## Native Dependencies (Debian / Ubuntu / Kali / Parrot OS)

```bash
sudo apt-get update
sudo apt-get install -y build-essential pkg-config libpcap-dev iproute2 iputils-ping
```

## Build & Quality Checks

```bash
cargo fmt --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test
cargo build --release
```

## Phase 1 CLI Usage

```bash
# List local interfaces (Ethernet, Wi-Fi, IPv4/IPv6, MAC, OUI)
netspecter interfaces

# Inspect CIDR subnet math and scope classification
netspecter cidr 192.168.1.0/24

# Inspect local routes and default gateways
netspecter discovery routes

# Inspect OS ARP / IPv6 Neighbor Discovery cache
netspecter discovery neighbors

# Discover hosts on all attached non-public local subnets
netspecter discovery local

# Discover hosts on a specific authorized CIDR block
netspecter discovery subnet 192.168.0.0/30

# Query persisted inventory from SQLite
netspecter discovery hosts --active-only

# Generate a default configuration file
netspecter config init netspecter.toml
```

## Security by Design

- Public targets are blocked by default (`scope.allow_public_targets = false`).
- Subnet host enumeration is bounded (`scope.max_hosts_per_run = 1024`).
- Non-responding hosts are classified as `Unknown` rather than assumed powered off.
- Every discovery action is recorded in the SQLite `audit_logs` table.
- Full packet payloads are disabled by default (`storage.store_packet_payloads = false`).
